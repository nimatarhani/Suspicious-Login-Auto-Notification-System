import json
import os


def save_alerts(alerts, file_path):
    alerts_dir = os.path.dirname(file_path)

    if alerts_dir:
        os.makedirs(alerts_dir, exist_ok=True)

    with open(file_path, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4, ensure_ascii=False)
