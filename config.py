"""CyberFortress configuration with safe local-development defaults."""
from __future__ import annotations

import os
import secrets
from environment import RUNTIME_DIR, configured, load_env

REPORT_DIR = RUNTIME_DIR / "reports"


def _local_secret() -> str:
    secret = os.getenv("CYBERFORTRESS_SECRET_KEY") or os.getenv("CARLSCAN_SECRET_KEY")
    if configured(secret):
        return secret
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    secret_file = RUNTIME_DIR / "session_secret"
    if secret_file.exists():
        return secret_file.read_text(encoding="utf-8").strip()
    generated = secrets.token_urlsafe(48)
    secret_file.write_text(generated, encoding="utf-8")
    return generated


load_env()
RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)


class Config:
    PRODUCT_NAME = "CyberFortress"
    TAGLINE = "Securing the Digital Future"
    PRODUCT_DESCRIPTION = (
        "Automated Web Application Vulnerability Assessment, Risk Analysis and Reporting Platform."
    )
    VERSION = "2.0.0-competition"
    SECRET_KEY = _local_secret()
    APP_USERNAME = os.getenv("CYBERFORTRESS_USERNAME", os.getenv("CARLSCAN_USERNAME", "demo"))
    APP_PASSWORD = os.getenv("CYBERFORTRESS_PASSWORD", os.getenv("CARLSCAN_PASSWORD", ""))
    APP_PASSWORD_HASH = os.getenv("CYBERFORTRESS_PASSWORD_HASH", "")
    DEMO_MODE = os.getenv("CYBERFORTRESS_DEMO_MODE", "true").lower() in {"1", "true", "yes", "on"}
    LAB_MODE = os.getenv("LAB_MODE", "vulnerable").lower()
    LAB_TARGET = os.getenv("CYBERFORTRESS_LAB_URL", "http://127.0.0.1:5001")
    APPROVED_TARGETS = os.getenv("CYBERFORTRESS_APPROVED_TARGETS", "http://127.0.0.1:5001,http://localhost:5001")
    DATABASE = os.getenv("CYBERFORTRESS_DATABASE_PATH", str(RUNTIME_DIR / "scan_history.db"))
    SETTINGS_FILE = os.getenv("CYBERFORTRESS_SETTINGS_PATH", str(RUNTIME_DIR / "settings.json"))
    SESSION_COOKIE_NAME = "cyberfortress_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("CYBERFORTRESS_COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = 60 * 60 * 4
    MAX_CONTENT_LENGTH = 1024 * 1024

