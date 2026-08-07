import base64
import csv
import io
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from flask import Flask, Response, flash, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from alerts import AlertService, parse_telegram_command
from alert_catalog import ALERT_CATALOG, default_alert_rules

DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
DB_PATH = DATA_DIR / "kkm.sqlite3"
SECRET_PATH = DATA_DIR / "secret.key"
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("kkm")

DEFAULTS = {
    "kkm_url": "http://192.168.10.254:5893/Execute",
    "kkm_user": "ADmin",
    "kkm_password": "",
    "num_device": "1",
    "id_device": "6b7f8a0f-ba56-4d5a-94e0-9fcffc4d1a17",
    "inn_kkm": "673001183402",
    "tax_variant": "1",
    "auto_close": "1",
    "close_time": "23:59:00",
    "poll_seconds": "5",
    "max_attempts": "3",
    "not_print": "1",
    "cashier_name": "",
    "cashier_vatin": "",
    "drift_warning_seconds": "60",
    "connection_fail_threshold": "3",
    "fn_warning_days": "30",
    "telegram_enabled": "0",
    "telegram_token": "",
    "telegram_chat_ids": "",
    "telegram_commands": "1",
    "email_enabled": "0",
    "smtp_host": "",
    "smtp_port": "587",
    "smtp_security": "starttls",
    "smtp_user": "",
    "smtp_password": "",
    "smtp_from": "",
    "smtp_to": "",
    "notify_levels": "INFO,WARNING,CRITICAL,RECOVERY",
    "repeat_minutes": "15",
    "mute_until": "0",
    "notify_close_success": "1",
    "alert_rules_json": json.dumps(default_alert_rules(), ensure_ascii=False),
}

runtime = {"connected": False, "checked_at": None, "data": None, "error": "Ожидание первой проверки", "drift": None, "failure_count": 0, "telegram_offset": 0}
runtime_lock = threading.Lock()
close_lock = threading.Lock()
scheduler_started = False
alerts_service = None


def db():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY, value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL, level TEXT NOT NULL,
            event_type TEXT NOT NULL, message TEXT NOT NULL,
            details TEXT
        );
        CREATE TABLE IF NOT EXISTS executions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL, kkt_date TEXT,
            source TEXT NOT NULL, status TEXT NOT NULL,
            session_number INTEGER, command_id TEXT,
            message TEXT, response TEXT
        );
        CREATE TABLE IF NOT EXISTS shift_monitor_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            session_state INTEGER,
            session_number INTEGER,
            kkt_time TEXT,
            observed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS shift_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            detected_at TEXT NOT NULL,
            kkt_time TEXT,
            event_type TEXT NOT NULL,
            source TEXT NOT NULL,
            session_number INTEGER,
            previous_state INTEGER,
            new_state INTEGER,
            message TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_shift_history_detected ON shift_history(detected_at DESC);
        """)
        if not conn.execute("SELECT 1 FROM users WHERE username='admin'").fetchone():
            conn.execute(
                "INSERT INTO users(username,password_hash,updated_at) VALUES(?,?,?)",
                ("admin", generate_password_hash("admin"), datetime.now().isoformat(timespec="seconds")),
            )
        for key, value in DEFAULTS.items():
            conn.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (key, value))
        row = conn.execute("SELECT value FROM settings WHERE key='close_time'").fetchone()
        if row and len(row[0]) == 5:
            conn.execute("UPDATE settings SET value=? WHERE key='close_time'", (row[0] + ":00",))
        row = conn.execute("SELECT value FROM settings WHERE key='alert_rules_json'").fetchone()
        try:
            current_rules = json.loads(row[0]) if row else {}
        except json.JSONDecodeError:
            current_rules = {}
        merged_rules = default_alert_rules()
        for key, value in current_rules.items():
            if key in merged_rules and isinstance(value, dict):
                merged_rules[key].update(value)
        conn.execute("UPDATE settings SET value=? WHERE key='alert_rules_json'",
                     (json.dumps(merged_rules, ensure_ascii=False),))
        if conn.execute("SELECT COUNT(*) FROM shift_history").fetchone()[0] == 0:
            conn.execute("""INSERT INTO shift_history
                (detected_at,kkt_time,event_type,source,session_number,previous_state,new_state,message)
                SELECT created_at,kkt_date,'closed',source,session_number,NULL,1,
                       'Импортировано из истории команд закрытия'
                FROM executions WHERE status='success' ORDER BY id""")


def settings():
    with db() as conn:
        return {r["key"]: r["value"] for r in conn.execute("SELECT key,value FROM settings")}


def add_event(level, event_type, message, details=None):
    with db() as conn:
        conn.execute(
            "INSERT INTO events(created_at,level,event_type,message,details) VALUES(?,?,?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), level, event_type, message,
             json.dumps(details, ensure_ascii=False) if details is not None else None),
        )
        conn.execute("DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 5000)")


def notify(event_type, level, title, message, active=True, force=False):
    if alerts_service:
        cfg = settings()
        info = ((runtime.get("data") or {}).get("Info") or {})
        cfg["_event_server_time"] = datetime.now().astimezone().isoformat(timespec="seconds")
        cfg["_event_kkt_time"] = info.get("DateTimeKKT")
        cfg["_time_drift"] = runtime.get("drift")
        return alerts_service.notify(cfg, event_type, level, title, message, active, force)
    return False


def monitor_conditions(result, drift, cfg):
    info = result.get("Info") or {}
    device = f'ККТ №{cfg.get("num_device", "1")} · смена {result.get("SessionNumber", "—")}'
    checks = [
        ("paper_over", bool(info.get("PaperOver")), "WARNING", "⚠️ Закончилась бумага", f"{device}\nККТ сообщает PaperOver=true"),
        ("ofd_docs", int(info.get("OFD_NumErrorDoc") or 0) > 0, "WARNING", "⚠️ Есть документы для ОФД", f'{device}\nНеотправленных документов: {info.get("OFD_NumErrorDoc", 0)}'),
        ("ofd_error", bool(info.get("OFD_Error")), "CRITICAL", "🔴 Ошибка ОФД", f'{device}\n{info.get("OFD_Error", "")}'),
        ("inactive", not bool(info.get("Active")), "CRITICAL", "🔴 ККТ неактивна", device),
        ("powered_off", not bool(info.get("OnOff")), "CRITICAL", "🔴 ККТ отключена", device),
        ("shift_expired", info.get("SessionState") == 3, "CRITICAL", "🔴 Смена истекла", device),
        ("time_drift", drift is not None and abs(drift) >= int(cfg.get("drift_warning_seconds", "60")), "WARNING", "⚠️ Расхождение времени ККТ", f"{device}\nРасхождение: {drift} секунд"),
        ("fn_memory", bool(info.get("FN_MemOverflowl")), "CRITICAL", "🔴 Память ФН заполнена", device),
    ]
    for key, active, level, title, message in checks:
        if active:
            notify(key, level, title, message, True)
        else:
            notify(key, "RECOVERY", "✅ Проблема устранена", f"{title.replace('🔴 ','').replace('⚠️ ','')}\n{device}", False)
    try:
        end = datetime.fromisoformat(info.get("FN_DateEnd"))
        days = (end.date() - datetime.now().date()).days
        active = days <= int(cfg.get("fn_warning_days", "30"))
        notify("fn_expiry", "WARNING" if active else "RECOVERY",
               "⚠️ Истекает срок ФН" if active else "✅ Срок ФН в норме",
               f"{device}\nДо окончания ФН: {days} дней", active)
    except (TypeError, ValueError):
        pass


def telegram_reply(cfg, chat_id, text, keyboard=None):
    payload = {"chat_id": str(chat_id), "text": text, "disable_web_page_preview": True}
    if keyboard:
        payload["reply_markup"] = keyboard
    return AlertService.telegram_api(cfg["telegram_token"], "sendMessage", payload)


def set_setting(key, value):
    with db() as conn:
        conn.execute("UPDATE settings SET value=? WHERE key=?", (str(value), key))


def add_shift_history(event_type, source, session_number, kkt_time,
                      previous_state=None, new_state=None, message=None):
    with db() as conn:
        conn.execute("""INSERT INTO shift_history
            (detected_at,kkt_time,event_type,source,session_number,previous_state,new_state,message)
            VALUES(?,?,?,?,?,?,?,?)""",
            (datetime.now().isoformat(timespec="seconds"), kkt_time, event_type, source,
             session_number, previous_state, new_state, message))
        conn.execute("DELETE FROM shift_history WHERE id NOT IN (SELECT id FROM shift_history ORDER BY id DESC LIMIT 10000)")


def monitor_shift_transition(result, emit=True):
    info = result.get("Info") or {}
    state = info.get("SessionState")
    session_number = result.get("SessionNumber")
    kkt_time = info.get("DateTimeKKT")
    if state not in (1, 2, 3):
        return
    with db() as conn:
        previous = conn.execute("SELECT * FROM shift_monitor_state WHERE id=1").fetchone()
        conn.execute("""INSERT INTO shift_monitor_state(id,session_state,session_number,kkt_time,observed_at)
                        VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                        session_state=excluded.session_state,session_number=excluded.session_number,
                        kkt_time=excluded.kkt_time,observed_at=excluded.observed_at""",
                     (state, session_number, kkt_time, datetime.now().isoformat(timespec="seconds")))
    if not previous or not emit:
        return
    previous_state = previous["session_state"]
    previous_number = previous["session_number"]
    opened = state in (2, 3) and (previous_state == 1 or previous_number != session_number)
    closed = state == 1 and previous_state in (2, 3)
    if opened:
        text = f"Смена №{session_number or '—'}\nВремя ККТ: {(kkt_time or '—').replace('T', ' ')}"
        add_shift_history("opened", "external", session_number, kkt_time,
                          previous_state, state, "Смена открыта вне KKM Control")
        add_event("info", "shift_opened", "Кассовая смена открыта",
                  {"session": session_number, "kkt_time": kkt_time})
        notify("shift_opened", "INFO", "🟢 Кассовая смена открыта", text, True, True)
    elif state == 3 and previous_state == 2:
        add_shift_history("expired", "external", session_number, kkt_time,
                          previous_state, state, "Кассовая смена истекла")
    elif closed:
        text = (f"Смена №{previous_number or session_number or '—'}\n"
                f"Время ККТ: {(kkt_time or '—').replace('T', ' ')}\n"
                "Закрытие обнаружено по изменению SessionState")
        add_shift_history("closed", "external", previous_number or session_number, kkt_time,
                          previous_state, state, "Смена закрыта вне KKM Control")
        add_event("info", "shift_closed", "Кассовая смена закрыта",
                  {"session": previous_number or session_number, "kkt_time": kkt_time})
        notify("shift_closed", "INFO", "🔵 Кассовая смена закрыта", text, True, True)


def process_telegram_commands():
    if not alerts_service:
        return
    cfg = settings()
    allowed = {x.strip() for x in cfg.get("telegram_chat_ids", "").replace(";", ",").split(",") if x.strip()}
    if cfg.get("telegram_enabled") != "1" or cfg.get("telegram_commands") != "1" or not allowed:
        return
    try:
        bot_username = runtime.get("telegram_bot_username")
        if not bot_username:
            try:
                identity = AlertService.telegram_api(cfg["telegram_token"], "getMe") or {}
                bot_username = identity.get("username", "")
                if bot_username:
                    runtime["telegram_bot_username"] = bot_username
            except Exception as exc:
                log.warning("telegram getMe: %s", exc)
                bot_username = ""
        updates = alerts_service.get_updates(cfg, runtime.get("telegram_offset", 0))
        for update in updates:
            runtime["telegram_offset"] = max(runtime.get("telegram_offset", 0), int(update["update_id"]) + 1)
            callback = update.get("callback_query")
            message = update.get("message") or (callback or {}).get("message") or {}
            chat_id = str((message.get("chat") or {}).get("id", ""))
            if chat_id not in allowed:
                continue
            if callback:
                data = callback.get("data")
                if data == "close_confirm":
                    ok, msg, _ = close_shift("telegram")
                    alerts_service.answer_callback(cfg, callback["id"], msg)
                    telegram_reply(cfg, chat_id, ("✅ " if ok else "🔴 ") + msg)
                else:
                    alerts_service.answer_callback(cfg, callback["id"], "Отменено")
                continue
            text = (message.get("text") or "").strip()
            chat_type = (message.get("chat") or {}).get("type", "private")
            cmd, parts = parse_telegram_command(text, chat_type, bot_username)
            if not cmd:
                continue
            data = runtime.get("data") or {}; info = data.get("Info") or {}
            state = {1: "закрыта", 2: "открыта", 3: "истекла"}.get(info.get("SessionState"), "неизвестно")
            if cmd == "/status":
                telegram_reply(cfg, chat_id,
                    f'🟢 СОСТОЯНИЕ ККТ\n\n'
                    f'Связь: {"есть" if runtime.get("connected") else "нет"}\n'
                    f'Время ККТ: {(info.get("DateTimeKKT") or "—").replace("T", " ")}\n'
                    f'Расхождение: {runtime.get("drift", "—")} сек.\n'
                    f'ОФД: {info.get("OFD_NumErrorDoc", "—")} неотправленных\n'
                    f'Бумага: {"закончилась" if info.get("PaperOver") else "в порядке"}\n'
                    f'ККТ активна: {"да" if info.get("Active") else "нет"}')
            elif cmd == "/shift":
                telegram_reply(cfg, chat_id,
                    f'🧾 КАССОВАЯ СМЕНА\n\n'
                    f'Номер: №{data.get("SessionNumber", "—")}\n'
                    f'Состояние: {state}\n'
                    f'Время ККТ: {(info.get("DateTimeKKT") or "—").replace("T", " ")}\n'
                    f'Автозакрытие: {cfg.get("close_time", "—")}\n'
                    f'Автоматизация: {"включена" if cfg.get("auto_close")=="1" else "выключена"}')
            elif cmd == "/history":
                with db() as conn:
                    rows = conn.execute("SELECT * FROM shift_history ORDER BY id DESC LIMIT 8").fetchall()
                event_labels = {"opened": ("🟢", "открыта"), "closed": ("🔵", "закрыта"), "expired": ("🔴", "истекла")}
                source_labels = {"external": "вне KKM Control", "automatic": "автоматически", "manual": "через веб", "telegram": "через Telegram"}
                lines = []
                for row in rows:
                    icon, action = event_labels.get(row["event_type"], ("•", row["event_type"]))
                    moment = (row["kkt_time"] or row["detected_at"]).replace("T", " ")
                    lines.append(f'{icon} {moment} — смена №{row["session_number"] or "—"} {action}\n   Источник: {source_labels.get(row["source"], row["source"])}')
                telegram_reply(cfg, chat_id, "📚 ИСТОРИЯ СМЕН\n\n" + ("\n\n".join(lines) or "Записей пока нет"))
            elif cmd == "/schedule":
                if len(parts) == 1:
                    telegram_reply(cfg, chat_id, f'⏱ Автозакрытие: {cfg.get("close_time", "—")}\nИзменить: /schedule HH:MM:SS')
                else:
                    datetime.strptime(parts[1], "%H:%M:%S")
                    set_setting("close_time", parts[1])
                    telegram_reply(cfg, chat_id, f"✅ Время автозакрытия изменено: {parts[1]}")
            elif cmd == "/alerts":
                if len(parts) == 2 and parts[1].lower() in ("on", "off"):
                    enabled = parts[1].lower() == "on"
                    set_setting("telegram_enabled", "1" if enabled else "0")
                    telegram_reply(cfg, chat_id, f'Telegram-уведомления: {"включены" if enabled else "выключены"}')
                else:
                    try:
                        rules = json.loads(cfg.get("alert_rules_json", ""))
                    except json.JSONDecodeError:
                        rules = default_alert_rules()
                    active_rules = [ALERT_CATALOG[k]["title"] for k, v in rules.items() if v.get("enabled") and k in ALERT_CATALOG]
                    mute_left = max(0, int((float(cfg.get("mute_until", "0"))-time.time())/60))
                    telegram_reply(cfg, chat_id,
                        f'🔔 НАСТРОЙКИ АЛЕРТОВ\n\n'
                        f'Telegram: {"включён" if cfg.get("telegram_enabled")=="1" else "выключен"}\n'
                        f'Email: {"включён" if cfg.get("email_enabled")=="1" else "выключен"}\n'
                        f'Активных правил: {len(active_rules)} из {len(ALERT_CATALOG)}\n'
                        f'Повтор: {cfg.get("repeat_minutes", "15")} мин.\n'
                        f'Тихий режим: {str(mute_left)+" мин." if mute_left else "выключен"}\n\n'
                        f'Управление: /alerts on|off, /mute MIN')
            elif cmd == "/mute":
                if len(parts) == 1:
                    mute_left = max(0, int((float(cfg.get("mute_until", "0"))-time.time())/60))
                    telegram_reply(cfg, chat_id, f'Тихий режим: {str(mute_left)+" мин." if mute_left else "выключен"}\n/mute 60 — включить\n/mute 0 — выключить')
                else:
                    minutes = max(0, min(1440, int(parts[1])))
                    set_setting("mute_until", 0 if minutes == 0 else time.time() + minutes * 60)
                    telegram_reply(cfg, chat_id, "✅ Тихий режим выключен" if minutes == 0 else f"🔕 Некритичные уведомления отключены на {minutes} мин.")
            elif cmd == "/close":
                keyboard = {"inline_keyboard": [[{"text": "Закрыть смену", "callback_data": "close_confirm"}, {"text": "Отмена", "callback_data": "close_cancel"}]]}
                telegram_reply(cfg, chat_id, f"⚠️ Закрыть смену №{data.get('SessionNumber', '—')}?", keyboard)
            elif cmd == "/help":
                suffix = f"@{bot_username}" if chat_type in {"group", "supergroup"} and bot_username else ""
                telegram_reply(cfg, chat_id, f"🤖 КОМАНДЫ\n\n/status{suffix} — состояние ККТ\n/shift{suffix} — кассовая смена\n/history{suffix} — история смен\n/schedule{suffix} — расписание\n/alerts{suffix} — настройки алертов\n/mute{suffix} — тихий режим\n/close{suffix} — закрыть смену\n/help{suffix} — эта справка")
            else:
                continue
    except Exception as exc:
        log.warning("telegram: %s", exc)


def command_id():
    return str(uuid.uuid4())


def execute(payload, cfg=None, timeout=45):
    cfg = cfg or settings()
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    auth = base64.b64encode(f'{cfg["kkm_user"]}:{cfg["kkm_password"]}'.encode()).decode()
    req = Request(cfg["kkm_url"], data=body, method="POST", headers={
        "Content-Type": "application/json; charset=UTF-8", "Authorization": f"Basic {auth}"
    })
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
    except HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}: {e.read().decode(errors='replace')[:500]}") from e
    except URLError as e:
        raise RuntimeError(f"KkmServer недоступен: {e.reason}") from e
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Некорректный JSON: {raw[:500]}") from e


def device_selector(cfg):
    return {
        "NumDevice": int(cfg.get("num_device", "1")),
        "IdDevice": cfg.get("id_device", ""),
        "InnKkm": cfg.get("inn_kkm", ""),
        "TaxVariant": cfg.get("tax_variant", ""),
    }


def list_devices(cfg=None):
    cfg = cfg or settings()
    return execute({"Command": "List", "IdCommand": command_id()}, cfg)


def discover_device(cfg=None, persist=True):
    cfg = cfg or settings()
    result = list_devices(cfg)
    if result.get("Status") != 0:
        raise RuntimeError(result.get("Error") or "Не удалось получить список устройств")
    units = result.get("ListUnit") or []
    fiscal = [u for u in units if u.get("IsRegisterCheck") is True or u.get("TypeDevice") == "Фискальный регистратор"]
    active = [u for u in fiscal if u.get("OnOff") is True and u.get("Active") is True]
    candidates = active or fiscal
    if not candidates:
        raise RuntimeError("В списке KkmServer не найдена фискальная ККТ")
    wanted_id = cfg.get("id_device", "")
    wanted_num = int(cfg.get("num_device", "1"))
    unit = next((u for u in candidates if wanted_id and u.get("IdDevice") == wanted_id), None)
    unit = unit or next((u for u in candidates if u.get("NumDevice") == wanted_num), None)
    if unit is None and len(candidates) == 1:
        unit = candidates[0]
    if unit is None:
        raise RuntimeError("Найдено несколько ККТ; укажите IdDevice в настройках")
    discovered = {
        "num_device": str(unit.get("NumDevice", wanted_num)),
        "id_device": unit.get("IdDevice") or "",
        "inn_kkm": unit.get("INN") or "",
        "tax_variant": unit.get("TaxVariant") or "",
    }
    cfg.update(discovered)
    if persist:
        with db() as conn:
            for key, value in discovered.items():
                conn.execute("UPDATE settings SET value=? WHERE key=?", (value, key))
    return unit


def get_kkt(cfg=None, retry_discovery=True):
    cfg = cfg or settings()
    payload = {"Command": "GetDataKKT", **device_selector(cfg), "IdCommand": command_id()}
    result = execute(payload, cfg)
    if result.get("Status") == 3 and retry_discovery:
        unit = discover_device(cfg, persist=True)
        add_event("warning", "device", "Селектор ККТ обновлён автоматически",
                  {"NumDevice": unit.get("NumDevice"), "IdDevice": unit.get("IdDevice")})
        payload = {"Command": "GetDataKKT", **device_selector(cfg), "IdCommand": command_id()}
        result = execute(payload, cfg)
    return result


def refresh_status(record_transition=True, shift_transition=None):
    if shift_transition is None:
        shift_transition = record_transition
    cfg = settings()
    before = runtime["connected"]
    try:
        result = get_kkt(cfg)
        if result.get("Status") != 0:
            raise RuntimeError(result.get("Error") or f'Status {result.get("Status")}')
        info = result.get("Info") or {}
        kkt_raw = info.get("DateTimeKKT")
        drift = None
        if kkt_raw:
            drift = int((datetime.now() - datetime.fromisoformat(kkt_raw)).total_seconds())
        with runtime_lock:
            failures = runtime.get("failure_count", 0)
            runtime.update(connected=True, checked_at=datetime.now().isoformat(timespec="seconds"),
                           data=result, error=None, drift=drift, failure_count=0)
        if record_transition and (not before or failures):
            add_event("success", "connection", "Соединение с KkmServer восстановлено")
            notify("connection", "RECOVERY", "✅ Связь с ККТ восстановлена",
                   f'Время ККТ: {kkt_raw or "—"}', False)
        monitor_conditions(result, drift, cfg)
        monitor_shift_transition(result, emit=shift_transition)
        return result
    except Exception as e:
        with runtime_lock:
            failures = runtime.get("failure_count", 0) + 1
            runtime.update(connected=False, checked_at=datetime.now().isoformat(timespec="seconds"),
                           error=str(e), failure_count=failures)
        threshold = int(cfg.get("connection_fail_threshold", "3"))
        if record_transition and before:
            add_event("error", "connection", "Соединение с KkmServer потеряно", {"error": str(e)})
        if failures >= threshold:
            notify("connection", "CRITICAL", "🔴 Нет связи с KkmServer",
                   f"Ошибок подряд: {failures}\n{e}", True)
        raise


def close_shift(source="manual"):
    if not close_lock.acquire(blocking=False):
        return False, "Закрытие смены уже выполняется", {"Status": 1}
    try:
        cfg = settings()
        before_data = runtime.get("data") or {}
        before_info = before_data.get("Info") or {}
        before_session = before_data.get("SessionNumber")
        previous_state = before_info.get("SessionState")
        cid = command_id()
        payload = {"Command": "CloseShift", **device_selector(cfg),
                   "CashierName": cfg["cashier_name"], "CashierVATIN": cfg["cashier_vatin"],
                   "NotPrint": cfg["not_print"] == "1", "IdCommand": cid}
        try:
            result = execute(payload, cfg)
        except Exception as first_error:
            # Ответ мог потеряться после принятия команды. Не дублируем CloseShift,
            # а проверяем исходный IdCommand через GetRezult.
            time.sleep(2)
            try:
                result = execute({"Command": "GetRezult", "IdCommand": cid}, cfg)
            except Exception:
                raise first_error
        deadline = time.monotonic() + 90
        while result.get("Status") in (1, 4) and time.monotonic() < deadline:
            time.sleep(2)
            result = execute({"Command": "GetRezult", "IdCommand": cid}, cfg)
        ok = result.get("Status") == 0
        session_no = result.get("SessionNumber")
        message = "Смена закрыта" if ok else (result.get("Error") or f'Status {result.get("Status")}')
        kkt_date = None
        completed_kkt_time = None
        try:
            current = refresh_status(False)
            completed_kkt_time = (current.get("Info") or {}).get("DateTimeKKT")
            kkt_date = (completed_kkt_time or "")[:10] or None
            if ok and (current.get("Info") or {}).get("SessionState") != 1:
                ok, message = False, "Команда выполнена, но закрытие смены не подтверждено"
        except Exception:
            if ok:
                message = "Команда выполнена; повторная проверка недоступна"
        with db() as conn:
            conn.execute("""INSERT INTO executions(created_at,kkt_date,source,status,session_number,command_id,message,response)
                            VALUES(?,?,?,?,?,?,?,?)""",
                         (datetime.now().isoformat(timespec="seconds"), kkt_date, source,
                          "success" if ok else "error", session_no, cid, message,
                          json.dumps(result, ensure_ascii=False)))
        add_event("success" if ok else "error", "close_shift", message,
                  {"source": source, "session": session_no, "command_id": cid})
        if ok:
            add_shift_history("closed", source, before_session or session_no, completed_kkt_time,
                              previous_state, 1, f"Смена закрыта: {source}")
        if ok and cfg.get("notify_close_success") == "1":
            notify(f"close_success_{kkt_date or datetime.now().date()}", "INFO", "✅ Кассовая смена закрыта",
                   f"Смена: №{session_no or '—'}\nИсточник: {source}\nПечать отчёта: {'нет' if cfg['not_print']=='1' else 'да'}", True, True)
        elif not ok:
            notify("close_failure", "CRITICAL", "🔴 Ошибка закрытия смены",
                   f"Смена: №{session_no or '—'}\nИсточник: {source}\nОшибка: {message}", True)
        return ok, message, result
    finally:
        close_lock.release()


def scheduler_loop():
    add_event("info", "service", "Фоновый контроль запущен")
    while True:
        cfg = settings()
        poll = max(2, min(60, int(cfg.get("poll_seconds", "5"))))
        try:
            result = refresh_status()
            info = result.get("Info") or {}
            kkt_time = datetime.fromisoformat(info["DateTimeKKT"])
            target = datetime.strptime(cfg["close_time"], "%H:%M:%S").time()
            if cfg["auto_close"] == "1" and kkt_time.time() >= target:
                state = info.get("SessionState")
                if state in (2, 3):
                    day = kkt_time.date().isoformat()
                    with db() as conn:
                        attempts = conn.execute(
                            "SELECT COUNT(*) FROM executions WHERE kkt_date=? AND source='automatic'", (day,)
                        ).fetchone()[0]
                    if attempts < int(cfg["max_attempts"]):
                        close_shift("automatic")
                elif state not in (1, None):
                    add_event("warning", "shift_state", f"Неизвестное состояние смены: {state}")
        except Exception as e:
            log.warning("scheduler: %s", e)
        process_telegram_commands()
        time.sleep(poll)


def get_secret():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not SECRET_PATH.exists():
        SECRET_PATH.write_text(secrets.token_hex(32))
        SECRET_PATH.chmod(0o600)
    return SECRET_PATH.read_text().strip()


def create_app():
    global scheduler_started, alerts_service
    init_db()
    alerts_service = AlertService(DB_PATH)
    app = Flask(__name__)
    app.secret_key = get_secret()
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

    def login_required(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get("user"):
                return redirect(url_for("login", next=request.path))
            return fn(*args, **kwargs)
        return wrapper

    def csrf_ok():
        return request.form.get("csrf") and secrets.compare_digest(request.form["csrf"], session.get("csrf", ""))

    @app.context_processor
    def common():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        default_password = False
        if session.get("user"):
            with db() as conn:
                row = conn.execute("SELECT password_hash FROM users WHERE username=?", (session["user"],)).fetchone()
            default_password = bool(row and check_password_hash(row["password_hash"], "admin"))
        return {"csrf_token": session["csrf"], "runtime": runtime, "default_password": default_password}

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            with db() as conn:
                user = conn.execute("SELECT * FROM users WHERE username=?", (request.form.get("username", ""),)).fetchone()
            if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
                session.clear(); session["user"] = user["username"]; session["csrf"] = secrets.token_hex(16)
                return redirect(url_for("dashboard"))
            flash("Неверный логин или пароль", "error")
        return render_template("login.html")

    @app.post("/logout")
    @login_required
    def logout():
        if csrf_ok(): session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    @login_required
    def dashboard():
        with db() as conn:
            events = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 8").fetchall()
            executions = conn.execute("SELECT * FROM executions ORDER BY id DESC LIMIT 5").fetchall()
        return render_template("dashboard.html", events=events, executions=executions, cfg=settings())

    @app.post("/refresh")
    @login_required
    def refresh():
        if not csrf_ok(): return "CSRF", 400
        try:
            refresh_status(False); flash("Параметры ККТ обновлены", "success")
        except Exception as e: flash(str(e), "error")
        return redirect(url_for("dashboard"))

    @app.post("/discover")
    @login_required
    def discover():
        if not csrf_ok(): return "CSRF", 400
        try:
            unit = discover_device()
            refresh_status(False)
            add_event("success", "device", "ККТ найдена и сохранена",
                      {"NumDevice": unit.get("NumDevice"), "IdDevice": unit.get("IdDevice")})
            flash(f'ККТ найдена: {unit.get("NameDevice", "ККТ")}, устройство №{unit.get("NumDevice")}', "success")
        except Exception as e:
            flash(str(e), "error")
        return redirect(url_for("dashboard"))

    @app.post("/close-shift")
    @login_required
    def close_manual():
        if not csrf_ok(): return "CSRF", 400
        try:
            current = refresh_status(False)
            state = (current.get("Info") or {}).get("SessionState")
            if state == 1:
                flash("Смена уже закрыта", "info")
            elif state in (2, 3):
                ok, msg, _ = close_shift("manual"); flash(msg, "success" if ok else "error")
            else: flash(f"Закрытие отменено: состояние смены {state}", "error")
        except Exception as e: flash(str(e), "error")
        return redirect(url_for("dashboard"))

    @app.route("/history")
    @login_required
    def history():
        with db() as conn:
            shifts = conn.execute("SELECT * FROM shift_history ORDER BY id DESC LIMIT 1000").fetchall()
            executions = conn.execute("SELECT * FROM executions ORDER BY id DESC LIMIT 500").fetchall()
            events = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 500").fetchall()
            notifications = conn.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 500").fetchall()
        return render_template("history.html", shifts=shifts, executions=executions,
                               events=events, notifications=notifications)

    @app.route("/shift-history.csv")
    @login_required
    def shift_history_csv():
        out = io.StringIO(); writer = csv.writer(out)
        writer.writerow(["Обнаружено", "Время ККТ", "Событие", "Источник", "Смена", "Предыдущее состояние", "Новое состояние", "Сообщение"])
        with db() as conn:
            for r in conn.execute("SELECT * FROM shift_history ORDER BY id DESC"):
                writer.writerow([r["detected_at"], r["kkt_time"], r["event_type"], r["source"],
                                 r["session_number"], r["previous_state"], r["new_state"], r["message"]])
        return Response("\ufeff" + out.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=kkm-shifts.csv"})

    @app.route("/history.csv")
    @login_required
    def history_csv():
        out = io.StringIO(); writer = csv.writer(out)
        writer.writerow(["Дата", "Дата ККТ", "Источник", "Статус", "Смена", "Команда", "Сообщение"])
        with db() as conn:
            for r in conn.execute("SELECT * FROM executions ORDER BY id DESC"):
                writer.writerow([r["created_at"], r["kkt_date"], r["source"], r["status"],
                                 r["session_number"], r["command_id"], r["message"]])
        return Response("\ufeff" + out.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=kkm-history.csv"})

    @app.route("/settings", methods=["GET", "POST"])
    @login_required
    def settings_page():
        if request.method == "POST":
            if not csrf_ok(): return "CSRF", 400
            allowed = ["kkm_url", "kkm_user", "kkm_password", "num_device", "id_device",
                       "inn_kkm", "tax_variant", "auto_close", "close_time", "poll_seconds",
                       "max_attempts", "not_print", "cashier_name", "cashier_vatin",
                       "drift_warning_seconds"]
            values = {k: request.form.get(k, "") for k in allowed}
            values["auto_close"] = "1" if request.form.get("auto_close") else "0"
            values["not_print"] = "1" if request.form.get("not_print") else "0"
            try:
                datetime.strptime(values["close_time"], "%H:%M:%S")
                int(values["num_device"]); int(values["poll_seconds"]); int(values["max_attempts"])
                with db() as conn:
                    for k, v in values.items(): conn.execute("UPDATE settings SET value=? WHERE key=?", (v, k))
                add_event("info", "settings", "Настройки изменены")
                flash("Настройки сохранены", "success")
            except ValueError:
                flash("Проверьте числовые поля и время", "error")
        return render_template("settings.html", cfg=settings())

    @app.route("/notifications", methods=["GET", "POST"])
    @login_required
    def notifications_page():
        cfg = settings()
        try:
            alert_rules = json.loads(cfg.get("alert_rules_json", ""))
        except json.JSONDecodeError:
            alert_rules = default_alert_rules()
        if request.method == "POST":
            if not csrf_ok(): return "CSRF", 400
            action = request.form.get("action", "save")
            if action == "test_telegram":
                try:
                    test_cfg = dict(cfg)
                    for key in DEFAULTS:
                        if key in request.form: test_cfg[key] = request.form.get(key, "")
                    alerts_service.send_telegram(test_cfg, "✅ Тест KKM Control", "Telegram подключён успешно")
                    flash("Тестовое сообщение отправлено", "success")
                except Exception as e: flash(str(e), "error")
            elif action == "test_email":
                try:
                    test_cfg = dict(cfg)
                    for key in DEFAULTS:
                        if key in request.form: test_cfg[key] = request.form.get(key, "")
                    alerts_service.send_email(test_cfg, "Тест KKM Control", "Email-уведомления настроены успешно.")
                    flash("Тестовое письмо отправлено", "success")
                except Exception as e: flash(str(e), "error")
            else:
                keys = ["telegram_token","telegram_chat_ids","smtp_host","smtp_port","smtp_security","smtp_user","smtp_password","smtp_from","smtp_to","notify_levels","repeat_minutes","connection_fail_threshold","fn_warning_days"]
                values = {k: request.form.get(k, "") for k in keys}
                for k in ["telegram_enabled","telegram_commands","email_enabled","notify_close_success"]:
                    values[k] = "1" if request.form.get(k) else "0"
                alert_rules = {
                    key: {
                        "enabled": bool(request.form.get(f"rule_{key}_enabled")),
                        "telegram": bool(request.form.get(f"rule_{key}_telegram")),
                        "email": bool(request.form.get(f"rule_{key}_email")),
                    }
                    for key in ALERT_CATALOG
                }
                values["alert_rules_json"] = json.dumps(alert_rules, ensure_ascii=False)
                try:
                    int(values["smtp_port"]); int(values["repeat_minutes"]); int(values["connection_fail_threshold"]); int(values["fn_warning_days"])
                    with db() as conn:
                        for k, v in values.items(): conn.execute("UPDATE settings SET value=? WHERE key=?", (v, k))
                    add_event("info", "notifications", "Настройки уведомлений изменены")
                    flash("Настройки уведомлений сохранены", "success")
                except ValueError: flash("Проверьте числовые поля", "error")
            cfg = settings()
            try:
                alert_rules = json.loads(cfg.get("alert_rules_json", ""))
            except json.JSONDecodeError:
                alert_rules = default_alert_rules()
        return render_template("notifications.html", cfg=cfg, alert_catalog=ALERT_CATALOG, alert_rules=alert_rules)

    @app.route("/password", methods=["GET", "POST"])
    @login_required
    def password():
        if request.method == "POST":
            if not csrf_ok(): return "CSRF", 400
            old, new, confirm = request.form.get("old", ""), request.form.get("new", ""), request.form.get("confirm", "")
            with db() as conn:
                user = conn.execute("SELECT * FROM users WHERE username=?", (session["user"],)).fetchone()
                if not check_password_hash(user["password_hash"], old): flash("Текущий пароль неверен", "error")
                elif len(new) < 8: flash("Новый пароль должен содержать не менее 8 символов", "error")
                elif new != confirm: flash("Пароли не совпадают", "error")
                else:
                    conn.execute("UPDATE users SET password_hash=?,updated_at=? WHERE id=?",
                                 (generate_password_hash(new), datetime.now().isoformat(timespec="seconds"), user["id"]))
                    add_event("info", "security", "Пароль администратора изменён")
                    flash("Пароль изменён", "success")
        return render_template("password.html")

    @app.get("/api/status")
    @login_required
    def api_status():
        with runtime_lock:
            snapshot = dict(runtime)
        snapshot["control_epoch_ms"] = int(time.time() * 1000)
        try:
            kkt_raw = ((snapshot.get("data") or {}).get("Info") or {}).get("DateTimeKKT")
            snapshot["kkt_epoch_ms"] = int(datetime.fromisoformat(kkt_raw).timestamp() * 1000) if kkt_raw else None
        except (TypeError, ValueError):
            snapshot["kkt_epoch_ms"] = None
        return jsonify(snapshot)

    @app.get("/healthz")
    def healthz():
        return jsonify({"status": "ok", "kkm_connected": runtime["connected"]}), 200

    if os.getenv("START_SCHEDULER", "1") == "1" and not scheduler_started:
        scheduler_started = True
        threading.Thread(target=scheduler_loop, daemon=True, name="kkm-scheduler").start()
    return app


app = create_app()
