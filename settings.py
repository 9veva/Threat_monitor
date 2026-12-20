"""Настройки проекта. Переменные окружения имеют приоритет над .env."""

import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env", interpolate=False)

DATA_DIR = ROOT / "data"
SURICATA_LOG = ROOT / os.getenv("SURICATA_LOG", "data/eve.jsonl")
OUTPUT_DIR = ROOT / os.getenv("OUTPUT_DIR", "output")
LOG_FILE = ROOT / os.getenv("LOG_FILE", "logs/application.jsonl")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
LOG_MAX_SIZE = 5 * 1024 * 1024
LOG_BACKUP_COUNT = 3

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
ABUSE_API_KEY = os.getenv("ABUSE_API_KEY", "").strip()
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"


def number(name, default, low, high, kind=int):
    """Проверяет диапазон, не выводя значение из .env."""
    try:
        value = kind(os.getenv(name, str(default)))
        if low <= value <= high:
            return value
    except ValueError:
        pass
    raise SystemExit(f"Проверьте {name} в .env. Допустимый диапазон {low} - {high}")


REQUEST_TIMEOUT = number("REQUEST_TIMEOUT", 10, 1, 120)
DNS_LIMIT = number("DNS_LIMIT", 10, 1, 1_000_000)
CVSS_LIMIT = number("CVSS_LIMIT", 7.0, 0, 10, float)
VT_LIMIT = number("VT_LIMIT", 3, 1, 1000)
ABUSE_LIMIT = number("ABUSE_LIMIT", 75, 1, 100)
