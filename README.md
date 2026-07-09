# Suspicious Authentication Detection & Auto-Alert System

A Python-based security monitoring project that detects suspicious authentication activity from login logs and automatically generates security alerts.  
The system simulates a lightweight SOAR-style detection and notification workflow by reading JSON login logs, applying rule-based detection logic, saving alerts, and sending Telegram notifications.

---

## Overview

This project analyzes authentication logs and detects suspicious login patterns such as:

- Brute Force attacks by username
- Brute Force attacks by IP address
- Password Spraying attempts
- Impossible Travel scenarios
- Successful login after multiple failed attempts

When suspicious behavior is detected, the system creates structured alerts containing severity, timestamp, user, IP address, message, and supporting evidence. Alerts are saved locally in JSON format and can also be sent to a Telegram bot.

---

## Features

- Parse login logs from JSON files
- Detect multiple authentication attack patterns
- Generate structured security alerts
- Save alerts to `alerts/alerts.json`
- Send alerts through Telegram Bot API
- Use `.env` for sensitive configuration
- Modular Python project structure
- Unit tests with `pytest`
- Resume-friendly cybersecurity automation project

---

## Detection Rules

### 1. Brute Force by User

Detects when a single user account receives multiple failed login attempts within a defined time window.

Example condition:

- Same username
- Multiple failed login attempts
- Within configured time window

Generated evidence may include:

- Failed attempt count
- Time window in minutes
- Source IP addresses

---

### 2. Brute Force by IP

Detects when a single IP address generates multiple failed login attempts within a defined time window.

Example condition:

- Same source IP
- Multiple failed login attempts
- Within configured time window

Generated evidence may include:

- Failed attempt count
- Time window in minutes
- Targeted users

---

### 3. Password Spraying

Detects when a single IP address attempts failed logins against multiple different users within a short time window.

Example condition:

- Same source IP
- Failed login attempts
- Multiple distinct usernames
- Within configured time window

Generated evidence may include:

- Distinct user count
- List of targeted users
- Time window in minutes

---

### 4. Impossible Travel

Detects when the same user logs in successfully from two different locations within an unrealistic time period.

Example condition:

- Same username
- Successful logins
- Different locations
- Time difference below configured threshold

---

### 5. Suspicious Success After Failures

Detects when a user has multiple failed login attempts followed by a successful login.

Example condition:

- Same username
- Several failed attempts
- Followed by a successful login
- Within configured time window

---

## Project Structure
```text
Suspicious Login & Auto-Notification System/
│
├── alerts/
│   └── alerts.json
│
├── data/
│   └── sample_logs.json
│
├── src/
│   ├── alert_writer.py
│   ├── config.py
│   ├── detector.py
│   ├── main.py
│   ├── notifier.py
│   └── parser.py
│
├── tests/
│   └── test_detector.py
│
├── .env
├── .env.example
├── .gitignore
├── README.md
└── requirements.txt

---

## Alert Format

Each generated alert follows a structured dictionary format:

json
{
  "alert_type": "Password Spraying",
  "severity": "Critical",
  "timestamp": "2026-07-02T08:17:16+00:00",
  "username": null,
  "ip": "192.0.2.45",
  "message": "IP 192.0.2.45 attempted failed logins against 4 different users within 5 minutes.",
  "evidence": {
"distinct_user_count": 4,
"distinct_users": ["user1", "user2", "user3", "user4"],
"time_window_minutes": 5
  }
}

---

## Sample Telegram Alert

text
[Critical] Password Spraying
User: Multiple users
IP: 192.0.2.45
Targeted Users Count: 4
Targeted Users: user1, user2, user3, user4
Time: 2026-07-02T08:17:16+00:00
Message: IP 192.0.2.45 attempted failed logins against 4 different users within 5 minutes.

---

## Installation

### 1. Clone the Repository

bash
git clone https://github.com/your-username/suspicious-auth-detection.git
cd suspicious-auth-detection

### 2. Create a Virtual Environment

bash
python -m venv venv

### 3. Activate the Virtual Environment

Windows:

bash
venv\Scripts\activate

Linux/macOS:

bash
source venv/bin/activate

### 4. Install Dependencies

bash
pip install -r requirements.txt

---

## Environment Variables

Create a `.env` file based on `.env.example`.

Example:

env
TELEGRAM_BOT_TOKEN=your_telegram_bot_token
TELEGRAM_CHAT_ID=your_telegram_chat_id

TIME_WINDOW_MINUTES=5
IMPOSSIBLE_TRAVEL_MINUTES=30
BRUTE_FORCE_USER_THRESHOLD=5
BRUTE_FORCE_IP_THRESHOLD=10
PASSWORD_SPRAYING_USER_THRESHOLD=4
SUCCESS_AFTER_FAILURES_THRESHOLD=3

Do not commit your real `.env` file to GitHub.

---

## Usage

Run the main program:

bash
python src/main.py

Expected workflow:

text
Loaded login logs successfully.
Generated security alerts.
Alerts saved to: alerts/alerts.json
Telegram alert sent successfully.

---

## Running Tests

This project includes unit tests for the detection logic.

Run tests with:

bash
pytest

Example output:

text
tests/test_detector.py .... [100%]
4 passed

---

## Security Notes

- Sensitive credentials are stored in `.env`
- `.env` should be excluded from Git using `.gitignore`
- `.env.example` is safe to commit and documents required variables
- Telegram token should be regenerated if accidentally exposed
- Detection logic is rule-based and designed for educational and portfolio purposes

---

## Technologies Used

- Python
- JSON
- Requests
- python-dotenv
- Pytest
- Telegram Bot API

---

## Future Improvements

- Add command-line arguments for custom log file paths
- Add CSV log support
- Add Discord or email notification support
- Add alert deduplication
- Add severity scoring
- Add Docker support
- Add GitHub Actions for automated testing
- Add a simple dashboard for alert visualization

---

## Resume Description

Suspicious Authentication Detection & Auto-Alert System is a Python-based security automation project that analyzes authentication logs, detects suspicious login behavior using rule-based detection logic, generates structured alerts, saves them in JSON format, and sends real-time Telegram notifications. The project includes modular code, environment-based configuration, and automated tests with pytest.

---

## Disclaimer

This project is created for educational, portfolio, and defensive security purposes. It uses simulated login logs and does not perform any offensive activity.


