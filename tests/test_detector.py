import sys
from pathlib import Path
from datetime import datetime, timedelta, timezone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import detector


BASE_TIME = datetime(2026, 7, 2, 8, 0, 0, tzinfo=timezone.utc)


def make_log(username, ip, status, minutes_offset=0, location="Tehran"):
    parsed_timestamp = BASE_TIME + timedelta(minutes=minutes_offset)

    return {
        "timestamp": parsed_timestamp.isoformat(),
        "parsed_timestamp": parsed_timestamp,
        "username": username,
        "ip": ip,
        "status": status,
        "location": location,
    }



def test_password_spraying_detection():
    logs = []

    for index in range(detector.PASSWORD_SPRAYING_USER_THRESHOLD):
        logs.append(
            make_log(
                username=f"user{index}",
                ip="192.0.2.45",
                status="Failed",
                minutes_offset=index,
            )
        )

    alerts = detector.detect_password_spraying(logs)

    assert len(alerts) >= 1
    assert alerts[0]["alert_type"] == "Password Spraying"
    assert alerts[0]["severity"] == "Critical"
    assert alerts[0]["ip"] == "192.0.2.45"
    assert alerts[0]["username"] is None
    assert alerts[0]["evidence"]["distinct_user_count"] >= detector.PASSWORD_SPRAYING_USER_THRESHOLD
    assert "distinct_users" in alerts[0]["evidence"]


def test_impossible_travel_detection():
    logs = [
        make_log(
            username="alex.r",
            ip="198.51.100.27",
            status="Success",
            minutes_offset=0,
            location="Tehran",
        ),
        make_log(
            username="alex.r",
            ip="198.51.100.28",
            status="Success",
            minutes_offset=10,
            location="London",
        ),
    ]

    alerts = detector.detect_impossible_travel(logs)

    assert len(alerts) >= 1
    assert alerts[0]["alert_type"] == "Impossible Travel"
    assert alerts[0]["severity"] == "Critical"
    assert alerts[0]["username"] == "alex.r"


def test_success_after_failures_detection():
    logs = []

    for index in range(detector.SUCCESS_AFTER_FAILURES_THRESHOLD):
        logs.append(
            make_log(
                username="mike.j",
                ip="198.51.100.8",
                status="Failed",
                minutes_offset=index,
            )
        )

    logs.append(
        make_log(
            username="mike.j",
            ip="198.51.100.8",
            status="Success",
            minutes_offset=detector.SUCCESS_AFTER_FAILURES_THRESHOLD,
        )
    )

    alerts = detector.detect_success_after_failures(logs)

    assert len(alerts) >= 1
    assert alerts[0]["alert_type"] == "Suspicious Success After Failures"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["username"] == "mike.j"


def test_normal_login_should_not_generate_alerts():
    logs = [
        make_log(
            username="normal.user",
            ip="203.0.113.10",
            status="Success",
            minutes_offset=0,
            location="Tehran",
        )
    ]

    alerts = detector.run_all_detections(logs)

    assert alerts == []
