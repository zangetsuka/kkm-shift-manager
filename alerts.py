import json
import smtplib
import ssl
import sqlite3
import time
from datetime import datetime
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from alert_catalog import default_alert_rules, normalize_event_type


def parse_telegram_command(text, chat_type, bot_username):
    """Return (command, parts) only when this bot is the intended recipient."""
    parts = (text or "").strip().split()
    if not parts or not parts[0].startswith("/"):
        return None, parts
    token = parts[0]
    if token.count("@") > 1:
        return None, parts
    if "@" in token:
        command, target = token.split("@", 1)
        expected = (bot_username or "").lstrip("@").casefold()
        if not target or not expected or target.casefold() != expected:
            return None, parts
    else:
        command = token
        if chat_type in {"group", "supergroup"}:
            return None, parts
    return command.casefold(), parts


class AlertService:
    def __init__(self, db_path):
        self.db_path = str(db_path)
        self.ensure_db()

    def conn(self):
        c = sqlite3.connect(self.db_path, timeout=20)
        c.row_factory = sqlite3.Row
        return c

    def ensure_db(self):
        with self.conn() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                event_type TEXT NOT NULL,
                level TEXT NOT NULL,
                channel TEXT NOT NULL,
                status TEXT NOT NULL,
                recipient TEXT,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                error TEXT
            );
            CREATE TABLE IF NOT EXISTS alert_state (
                event_type TEXT PRIMARY KEY,
                active INTEGER NOT NULL DEFAULT 0,
                last_sent_at REAL,
                last_value TEXT
            );
            """)

    def record(self, event_type, level, channel, status, recipient, title, message, error=None):
        with self.conn() as c:
            c.execute("""INSERT INTO notifications
                (created_at,event_type,level,channel,status,recipient,title,message,error)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                (datetime.now().isoformat(timespec="seconds"), event_type, level, channel,
                 status, recipient, title, message, error))
            c.execute("DELETE FROM notifications WHERE id NOT IN (SELECT id FROM notifications ORDER BY id DESC LIMIT 5000)")

    @staticmethod
    def telegram_api(token, method, payload=None, timeout=15):
        url = "https://api.telegram.org/bot" + token + "/" + method
        data = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        req = Request(url, data=data, method="POST", headers={"Content-Type": "application/json"})
        try:
            with urlopen(req, timeout=timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError) as exc:
            raise RuntimeError(f"Telegram API: {exc}") from exc
        if not result.get("ok"):
            raise RuntimeError(result.get("description") or "Telegram API error")
        return result.get("result")

    def send_telegram(self, cfg, title, message, keyboard=None):
        token = cfg.get("telegram_token", "").strip()
        chat_ids = [x.strip() for x in cfg.get("telegram_chat_ids", "").replace(";", ",").split(",") if x.strip()]
        if not token or not chat_ids:
            raise RuntimeError("Не задан токен или chat_id Telegram")
        errors = []
        for chat_id in chat_ids:
            payload = {"chat_id": chat_id, "text": f"{title}\n\n{message}", "disable_web_page_preview": True}
            if keyboard:
                payload["reply_markup"] = keyboard
            try:
                self.telegram_api(token, "sendMessage", payload)
                self.record("direct", "INFO", "telegram", "sent", chat_id, title, message)
            except Exception as exc:
                self.record("direct", "ERROR", "telegram", "error", chat_id, title, message, str(exc))
                errors.append(f"{chat_id}: {exc}")
        if errors:
            raise RuntimeError("; ".join(errors))

    @staticmethod
    def build_email(cfg, title, message):
        recipients = [x.strip() for x in cfg.get("smtp_to", "").replace(";", ",").split(",") if x.strip()]
        raw_event_time = cfg.get("_event_server_time")
        try:
            event_time = datetime.fromisoformat(raw_event_time) if raw_event_time else datetime.now().astimezone()
        except (TypeError, ValueError):
            event_time = datetime.now().astimezone()
        if event_time.tzinfo is None:
            event_time = event_time.astimezone()

        details = [
            message,
            "",
            "---",
            f"Время события (сервер контроля): {event_time.strftime('%d.%m.%Y %H:%M:%S %Z')}",
        ]
        kkt_time = cfg.get("_event_kkt_time")
        if kkt_time:
            details.append(f"Время ККТ: {str(kkt_time).replace('T', ' ')}")
        drift = cfg.get("_time_drift")
        if drift is not None:
            drift = int(drift)
            if abs(drift) <= 1:
                details.append("Расхождение: время синхронизировано")
            elif drift > 0:
                details.append(f"Расхождение: ККТ отстаёт на {drift} с")
            else:
                details.append(f"Расхождение: ККТ спешит на {abs(drift)} с")

        msg = EmailMessage()
        msg["Subject"] = title
        msg["From"] = cfg.get("smtp_from") or cfg.get("smtp_user") or "kkm@localhost"
        msg["To"] = ", ".join(recipients)
        msg["Date"] = format_datetime(event_time)
        msg["Message-ID"] = make_msgid(domain=(msg["From"].split("@", 1)[1] if "@" in msg["From"] else None))
        msg.set_content("\n".join(details))
        return msg, recipients

    def send_email(self, cfg, title, message):
        host = cfg.get("smtp_host", "").strip()
        msg, recipients = self.build_email(cfg, title, message)
        if not host or not recipients:
            raise RuntimeError("Не задан SMTP-сервер или получатели")
        port = int(cfg.get("smtp_port", "587"))
        security = cfg.get("smtp_security", "starttls")
        try:
            if security == "ssl":
                server = smtplib.SMTP_SSL(host, port, timeout=20, context=ssl.create_default_context())
            else:
                server = smtplib.SMTP(host, port, timeout=20)
            with server:
                if security == "starttls":
                    server.starttls(context=ssl.create_default_context())
                if cfg.get("smtp_user"):
                    server.login(cfg.get("smtp_user"), cfg.get("smtp_password", ""))
                server.send_message(msg)
            self.record("direct", "INFO", "email", "sent", ",".join(recipients), title, msg.get_content())
        except Exception as exc:
            self.record("direct", "ERROR", "email", "error", ",".join(recipients), title, message, str(exc))
            raise

    def notify(self, cfg, event_type, level, title, message, active=True, force=False):
        try:
            rules = json.loads(cfg.get("alert_rules_json", ""))
        except (TypeError, json.JSONDecodeError):
            rules = default_alert_rules()
        rule_key = normalize_event_type(event_type)
        rule = rules.get(rule_key, {"enabled": True, "telegram": True, "email": True})
        if not rule.get("enabled", True):
            return False
        levels = {x.strip().upper() for x in cfg.get("notify_levels", "INFO,WARNING,CRITICAL,RECOVERY").split(",")}
        if level.upper() not in levels and not force:
            return False
        muted_until = float(cfg.get("mute_until", "0") or 0)
        if time.time() < muted_until and level.upper() not in {"CRITICAL", "RECOVERY"} and not force:
            return False
        repeat = max(60, int(cfg.get("repeat_minutes", "15")) * 60)
        with self.conn() as c:
            state = c.execute("SELECT * FROM alert_state WHERE event_type=?", (event_type,)).fetchone()
            now = time.time()
            if not force and not state and not active:
                return False
            if not force and state:
                if bool(state["active"]) == bool(active):
                    if not active or (state["last_sent_at"] and now - state["last_sent_at"] < repeat):
                        return False
            c.execute("""INSERT INTO alert_state(event_type,active,last_sent_at,last_value)
                         VALUES(?,?,?,?) ON CONFLICT(event_type) DO UPDATE SET
                         active=excluded.active,last_sent_at=excluded.last_sent_at,last_value=excluded.last_value""",
                      (event_type, 1 if active else 0, now, message[:1000]))
        sent = False
        if cfg.get("telegram_enabled") == "1" and rule.get("telegram", True):
            try:
                self.send_telegram(cfg, title, message)
                self.record(event_type, level, "telegram", "sent", cfg.get("telegram_chat_ids"), title, message)
                sent = True
            except Exception as exc:
                self.record(event_type, level, "telegram", "error", cfg.get("telegram_chat_ids"), title, message, str(exc))
        if cfg.get("email_enabled") == "1" and rule.get("email", True):
            try:
                self.send_email(cfg, title, message)
                self.record(event_type, level, "email", "sent", cfg.get("smtp_to"), title, message)
                sent = True
            except Exception as exc:
                self.record(event_type, level, "email", "error", cfg.get("smtp_to"), title, message, str(exc))
        return sent

    def get_updates(self, cfg, offset=0):
        token = cfg.get("telegram_token", "").strip()
        if not token or cfg.get("telegram_commands") != "1":
            return []
        return self.telegram_api(token, "getUpdates", {"offset": offset, "timeout": 0, "allowed_updates": ["message", "callback_query"]}, timeout=10) or []

    def answer_callback(self, cfg, callback_id, text):
        token = cfg.get("telegram_token", "").strip()
        if token:
            self.telegram_api(token, "answerCallbackQuery", {"callback_query_id": callback_id, "text": text})
