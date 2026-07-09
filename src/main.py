from config import (
    LOG_FILE_PATH,
    ALERT_FILE_PATH,
    ENABLE_TELEGRAM_ALERTS,
    TELEGRAM_BOT_TOKEN,
    TELEGRAM_CHAT_ID,
)
from parser import load_logs
from detector import run_all_detections
from alert_writer import save_alerts
from notifier import send_telegram_alert, format_alert_message


def main():
    logs = load_logs(LOG_FILE_PATH)
    alerts = run_all_detections(logs)

    save_alerts(alerts, ALERT_FILE_PATH)

    print(f"Loaded {len(logs)} login logs successfully.")
    print(f"Generated {len(alerts)} security alerts.")
    print(f"Alerts saved to: {ALERT_FILE_PATH}")

    for alert in alerts:
        print("-" * 60)
        print(f"Type: {alert['alert_type']}")
        print(f"Severity: {alert['severity']}")
        print(f"Message: {alert['message']}")

        if ENABLE_TELEGRAM_ALERTS and TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID:
            message = format_alert_message(alert)
            response = send_telegram_alert(
                TELEGRAM_BOT_TOKEN,
                TELEGRAM_CHAT_ID,
                message
            )

            if response.status_code == 200:
                print("Telegram alert sent successfully.")
            else:
                print(f"Failed to send Telegram alert: {response.text}")


if __name__ == "__main__":
    main()
