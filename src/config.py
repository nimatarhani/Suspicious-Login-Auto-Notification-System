import os
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

LOG_FILE_PATH = os.path.join(BASE_DIR, "data", "login_logs.json")
ALERT_FILE_PATH = os.path.join(BASE_DIR, "alerts", "alerts.json")

TIME_WINDOW_MINUTES = int(os.getenv("TIME_WINDOW_MINUTES", 5))
IMPOSSIBLE_TRAVEL_MINUTES = int(os.getenv("IMPOSSIBLE_TRAVEL_MINUTES", 10))

BRUTE_FORCE_USER_THRESHOLD = int(os.getenv("BRUTE_FORCE_USER_THRESHOLD", 5))
BRUTE_FORCE_IP_THRESHOLD = int(os.getenv("BRUTE_FORCE_IP_THRESHOLD", 10))
PASSWORD_SPRAYING_USER_THRESHOLD = int(os.getenv("PASSWORD_SPRAYING_USER_THRESHOLD", 4))
SUCCESS_AFTER_FAILURES_THRESHOLD = int(os.getenv("SUCCESS_AFTER_FAILURES_THRESHOLD", 4))

ENABLE_TELEGRAM_ALERTS = os.getenv("ENABLE_TELEGRAM_ALERTS", "false").lower() == "true"
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
