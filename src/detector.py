from datetime import timedelta

from config import (
    TIME_WINDOW_MINUTES,
    IMPOSSIBLE_TRAVEL_MINUTES,
    BRUTE_FORCE_USER_THRESHOLD,
    BRUTE_FORCE_IP_THRESHOLD,
    PASSWORD_SPRAYING_USER_THRESHOLD,
    SUCCESS_AFTER_FAILURES_THRESHOLD,
)


def create_alert(alert_type, severity, message, timestamp, username=None, ip=None, evidence=None):
    return {
        "alert_type": alert_type,
        "severity": severity,
        "timestamp": timestamp.isoformat(),
        "username": username,
        "ip": ip,
        "message": message,
        "evidence": evidence or {},
    }


def detect_brute_force_by_user(logs):
    alerts = []
    time_window = timedelta(minutes=TIME_WINDOW_MINUTES)

    failed_logs = [log for log in logs if log["status"] == "Failed"]

    for current_log in failed_logs:
        username = current_log["username"]
        current_time = current_log["parsed_timestamp"]

        related_failures = [
            log for log in failed_logs
            if log["username"] == username
            and current_time - time_window <= log["parsed_timestamp"] <= current_time
        ]

        if len(related_failures) >= BRUTE_FORCE_USER_THRESHOLD:
            alerts.append(
                create_alert(
                    alert_type="Brute Force Against User",
                    severity="High",
                    username=username,
                    ip=current_log["ip"],
                    timestamp=current_time,
                    message=f"User {username} had {len(related_failures)} failed login attempts within {TIME_WINDOW_MINUTES} minutes.",
                    evidence={
                        "failed_count": len(related_failures),
                        "time_window_minutes": TIME_WINDOW_MINUTES,
                        "ips": sorted({log["ip"] for log in related_failures}),
                    },
                )
            )

    return alerts


def detect_brute_force_by_ip(logs):
    alerts = []
    time_window = timedelta(minutes=TIME_WINDOW_MINUTES)

    failed_logs = [log for log in logs if log["status"] == "Failed"]

    for current_log in failed_logs:
        ip = current_log["ip"]
        current_time = current_log["parsed_timestamp"]

        related_failures = [
            log for log in failed_logs
            if log["ip"] == ip
            and current_time - time_window <= log["parsed_timestamp"] <= current_time
        ]

        if len(related_failures) >= BRUTE_FORCE_IP_THRESHOLD:
            alerts.append(
                create_alert(
                    alert_type="Brute Force From IP",
                    severity="High",
                    ip=ip,
                    timestamp=current_time,
                    message=f"IP {ip} generated {len(related_failures)} failed login attempts within {TIME_WINDOW_MINUTES} minutes.",
                    evidence={
                        "failed_count": len(related_failures),
                        "time_window_minutes": TIME_WINDOW_MINUTES,
                        "targeted_users": sorted({log["username"] for log in related_failures}),
                    },
                )
            )

    return alerts


def detect_password_spraying(logs):
    alerts = []
    time_window = timedelta(minutes=TIME_WINDOW_MINUTES)

    failed_logs = [log for log in logs if log["status"] == "Failed"]

    for current_log in failed_logs:
        ip = current_log["ip"]
        current_time = current_log["parsed_timestamp"]

        related_failures = [
            log for log in failed_logs
            if log["ip"] == ip
            and current_time - time_window <= log["parsed_timestamp"] <= current_time
        ]

        targeted_users = sorted({log["username"] for log in related_failures})

        if len(targeted_users) >= PASSWORD_SPRAYING_USER_THRESHOLD:
            alerts.append(
                create_alert(
                    alert_type="Password Spraying",
                    severity="Critical",
                    username=None,
                    ip=ip,
                    timestamp=current_time,
                    message=f"IP {ip} attempted failed logins against {len(targeted_users)} different users within {TIME_WINDOW_MINUTES} minutes.",
                    evidence={
                        "distinct_user_count": len(targeted_users),
                        "distinct_users": targeted_users,
                        "time_window_minutes": TIME_WINDOW_MINUTES,
                    },
                )
            )

    return alerts


def detect_impossible_travel(logs):
    alerts = []
    max_time_gap = timedelta(minutes=IMPOSSIBLE_TRAVEL_MINUTES)

    success_logs = [log for log in logs if log["status"] == "Success"]

    for current_index, current_log in enumerate(success_logs):
        for previous_log in success_logs[:current_index]:
            same_user = current_log["username"] == previous_log["username"]
            different_location = current_log["location"] != previous_log["location"]

            time_difference = current_log["parsed_timestamp"] - previous_log["parsed_timestamp"]

            if same_user and different_location and timedelta(0) <= time_difference <= max_time_gap:
                alerts.append(
                    create_alert(
                        alert_type="Impossible Travel",
                        severity="Critical",
                        username=current_log["username"],
                        ip=current_log["ip"],
                        timestamp=current_log["parsed_timestamp"],
                        message=(
                            f"User {current_log['username']} logged in successfully from "
                            f"{previous_log['location']} and {current_log['location']} within "
                            f"{IMPOSSIBLE_TRAVEL_MINUTES} minutes."
                        ),
                        evidence={
                            "previous_location": previous_log["location"],
                            "current_location": current_log["location"],
                            "previous_time": previous_log["timestamp"],
                            "current_time": current_log["timestamp"],
                            "previous_ip": previous_log["ip"],
                            "current_ip": current_log["ip"],
                        },
                    )
                )

    return alerts


def detect_success_after_failures(logs):
    alerts = []
    time_window = timedelta(minutes=TIME_WINDOW_MINUTES)

    success_logs = [log for log in logs if log["status"] == "Success"]
    failed_logs = [log for log in logs if log["status"] == "Failed"]

    for success_log in success_logs:
        username = success_log["username"]
        success_time = success_log["parsed_timestamp"]

        previous_failures = [
            log for log in failed_logs
            if log["username"] == username
            and success_time - time_window <= log["parsed_timestamp"] < success_time
        ]

        if len(previous_failures) >= SUCCESS_AFTER_FAILURES_THRESHOLD:
            alerts.append(
                create_alert(
                    alert_type="Suspicious Success After Failures",
                    severity="High",
                    username=username,
                    ip=success_log["ip"],
                    timestamp=success_time,
                    message=f"User {username} had {len(previous_failures)} failed attempts before a successful login.",
                    evidence={
                        "failed_count_before_success": len(previous_failures),
                        "time_window_minutes": TIME_WINDOW_MINUTES,
                        "success_ip": success_log["ip"],
                        "failure_ips": sorted({log["ip"] for log in previous_failures}),
                    },
                )
            )

    return alerts


def run_all_detections(logs):
    alerts = []

    alerts.extend(detect_brute_force_by_user(logs))
    alerts.extend(detect_brute_force_by_ip(logs))
    alerts.extend(detect_password_spraying(logs))
    alerts.extend(detect_impossible_travel(logs))
    alerts.extend(detect_success_after_failures(logs))

    return alerts
