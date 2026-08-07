import ast
from pathlib import Path

root = Path(__file__).parents[1]
ast.parse((root / 'app.py').read_text())
required = ['Dockerfile','docker-compose.yml','README.md','templates/dashboard.html','templates/login.html','static/style.css']
for item in required:
    assert (root / item).exists(), item
text = (root / 'app.py').read_text()
assert '"Command": "CloseShift"' in text
assert '"Command": "OpenShift"' not in text
assert 'DateTimeKKT' in text
assert '"Command": "List"' in text
assert 'IdDevice' in text
assert 'telegram_token' in text
assert '%H:%M:%S' in text
assert (root / 'alerts.py').exists()
assert (root / 'alert_catalog.py').exists()
assert 'alert_rules_json' in text
assert '/help' in text
assert 'parse_telegram_command' in text
assert 'telegram_bot_username' in text
assert 'getMe' in text
assert 'elif cmd == "/help"' in text
assert 'monitor_shift_transition' in text
assert 'shift_monitor_state' in text
assert 'shift_history' in text
assert 'add_shift_history' in text
assert 'shift_history_csv' in text
history_template = (root / 'templates/history.html').read_text()
assert 'data-shift-row' in history_template
assert 'Открытия' in history_template
assert 'Закрытия' in history_template
catalog_text = (root / 'alert_catalog.py').read_text()
assert '"shift_opened"' in catalog_text
assert '"shift_closed"' in catalog_text
assert 'control_epoch_ms' in text
assert 'kkt_epoch_ms' in text
alerts_text = (root / 'alerts.py').read_text()
assert 'format_datetime' in alerts_text
assert 'Message-ID' in alerts_text
assert 'Время события (сервер контроля)' in alerts_text
assert 'data-kkt-clock' in (root / 'templates/dashboard.html').read_text()
assert 'ККТ отстаёт от сервера контроля' in (root / 'templates/dashboard.html').read_text()
assert (root / 'templates/notifications.html').exists()
assert '"NotPrint": cfg["not_print"] == "1"' in text
print('static checks: OK')
