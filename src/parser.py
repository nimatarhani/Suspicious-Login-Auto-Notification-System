import json
from datetime import datetime


REQUIRED_FIELDS = {"username", "ip", "timestamp", "status", "location"}
VALID_STATUSES = {"Success", "Failed"}


def parse_timestamp(timestamp):
    return datetime.fromisoformat(timestamp)


def validate_log(log):
    missing_fields = REQUIRED_FIELDS - set(log.keys())

    if missing_fields:
        raise ValueError(f"Missing required fields: {missing_fields}")

    if log["status"] not in VALID_STATUSES:
        raise ValueError(f"Invalid status: {log['status']}")

    parse_timestamp(log["timestamp"])


def load_logs(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        logs = json.load(file)

    if not isinstance(logs, list):
        raise ValueError("Log file must contain a JSON array.")

    for log in logs:
        validate_log(log)
        log["parsed_timestamp"] = parse_timestamp(log["timestamp"])

    return sorted(logs, key=lambda item: item["parsed_timestamp"])
