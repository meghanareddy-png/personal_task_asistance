"""
config.py
Central configuration module for Personal Task Assistance.
Loads environment variables from .env and defines project-wide paths and settings.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Base directory of the project (the folder where config.py is located)
BASE_DIR = Path(__file__).resolve().parent

# Load environment variables from the .env file in the project root
load_dotenv(BASE_DIR / ".env")

# Application metadata
APP_NAME = "Personal Task Assistance"
APP_VERSION = "0.1.0"

# Database configuration (stored inside a 'data' folder)
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
DATABASE_PATH = Path(os.getenv("DATABASE_PATH", str(DATA_DIR / "tasks.db")))

# Google Gemini API settings (used starting in Phase 7)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

# Google Calendar OAuth settings (used starting in Phase 9)
GOOGLE_CREDENTIALS_FILE = Path(
    os.getenv("GOOGLE_CREDENTIALS_FILE", str(BASE_DIR / "credentials.json"))
)
GOOGLE_TOKEN_FILE = Path(
    os.getenv("GOOGLE_TOKEN_FILE", str(BASE_DIR / "token.json"))
)
# Request only the minimum permission needed to read and manage calendar events
GOOGLE_CALENDAR_SCOPES = ["https://www.googleapis.com/auth/calendar.events"]

# Default timezone for scheduling and reminders
DEFAULT_TIMEZONE = os.getenv("DEFAULT_TIMEZONE", "UTC")
