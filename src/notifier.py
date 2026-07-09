import requests


def format_alert_message(alert):
    evidence = alert.get("evidence", {})

    lines = [
        f"[{alert['severity']}] {alert['alert_type']}",
    ]

    if alert.get("username"):
        lines.append(f"User: {alert['username']}")
    elif alert["alert_type"] == "Password Spraying":
        lines.append("User: Multiple users")

    if alert.get("ip"):
        lines.append(f"IP: {alert['ip']}")

    if evidence.get("distinct_user_count"):
        lines.append(f"Targeted Users Count: {evidence['distinct_user_count']}")

    if evidence.get("distinct_users"):
        lines.append(f"Targeted Users: {', '.join(evidence['distinct_users'])}")

    lines.append(f"Time: {alert.get('timestamp', 'N/A')}")
    lines.append(f"Message: {alert.get('message', '')}")

    return "\n".join(lines)



def send_telegram_alert(bot_token, chat_id, message):
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

    payload = {
        "chat_id": chat_id,
        "text": message
    }

    response = requests.post(url, json=payload, timeout=10)
    return response
