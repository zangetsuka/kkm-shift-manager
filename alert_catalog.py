ALERT_CATALOG = {
    "shift_opened": {
        "title": "Открытие кассовой смены",
        "level": "INFO",
        "description": "Переход SessionState из закрытого состояния в открытое",
        "telegram": True,
        "email": False,
    },
    "shift_closed": {
        "title": "Закрытие кассовой смены",
        "level": "INFO",
        "description": "Переход SessionState из открытого состояния в закрытое",
        "telegram": True,
        "email": False,
    },
    "close_success": {
        "title": "Успешное закрытие смены",
        "level": "INFO",
        "description": "Смена закрыта и состояние подтверждено",
        "telegram": True,
        "email": False,
    },
    "close_failure": {
        "title": "Ошибка закрытия смены",
        "level": "CRITICAL",
        "description": "Команда завершилась ошибкой или закрытие не подтверждено",
        "telegram": True,
        "email": True,
    },
    "connection": {
        "title": "Связь с KkmServer",
        "level": "CRITICAL",
        "description": "Потеря соединения и последующее восстановление",
        "telegram": True,
        "email": True,
    },
    "shift_expired": {
        "title": "Смена истекла",
        "level": "CRITICAL",
        "description": "ККТ вернула SessionState=3",
        "telegram": True,
        "email": True,
    },
    "paper_over": {
        "title": "Закончилась бумага",
        "level": "WARNING",
        "description": "ККТ вернула PaperOver=true",
        "telegram": True,
        "email": False,
    },
    "ofd_docs": {
        "title": "Документы не отправлены в ОФД",
        "level": "WARNING",
        "description": "OFD_NumErrorDoc больше нуля",
        "telegram": True,
        "email": True,
    },
    "ofd_error": {
        "title": "Ошибка ОФД",
        "level": "CRITICAL",
        "description": "Поле OFD_Error содержит ошибку",
        "telegram": True,
        "email": True,
    },
    "inactive": {
        "title": "ККТ неактивна",
        "level": "CRITICAL",
        "description": "ККТ вернула Active=false",
        "telegram": True,
        "email": True,
    },
    "powered_off": {
        "title": "ККТ отключена",
        "level": "CRITICAL",
        "description": "ККТ вернула OnOff=false",
        "telegram": True,
        "email": True,
    },
    "time_drift": {
        "title": "Расхождение времени",
        "level": "WARNING",
        "description": "Часы ККТ отличаются больше установленного порога",
        "telegram": True,
        "email": False,
    },
    "fn_memory": {
        "title": "Память ФН заполнена",
        "level": "CRITICAL",
        "description": "ККТ вернула FN_MemOverflowl=true",
        "telegram": True,
        "email": True,
    },
    "fn_expiry": {
        "title": "Истекает срок ФН",
        "level": "WARNING",
        "description": "До FN_DateEnd осталось меньше заданного числа дней",
        "telegram": True,
        "email": True,
    },
}


def default_alert_rules():
    return {
        key: {
            "enabled": True,
            "telegram": bool(value["telegram"]),
            "email": bool(value["email"]),
        }
        for key, value in ALERT_CATALOG.items()
    }


def normalize_event_type(event_type):
    if event_type.startswith("close_success_"):
        return "close_success"
    return event_type
