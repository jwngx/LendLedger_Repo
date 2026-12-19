"""Application configuration with secure defaults.

Reads sensitive settings from environment variables so secrets are never
hardcoded in source code. In local development, generates and persists a
cryptographically random secret key inside `.secret_key`.
"""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"


def _load_or_create_dev_secret(secret_file: Path) -> str:
    """Return a stable random secret key for local runs without env config."""
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_hex(32)
    secret_file.write_text(generated, encoding="utf-8")
    try:
        os.chmod(secret_file, 0o600)
    except OSError:
        pass
    return generated


def _resolve_database_url() -> str:
    """Resolve and normalize cloud PostgreSQL URLs or fall back to local SQLite."""
    raw = (
        os.environ.get("LENDLEDGER_DATABASE_URL")
        or os.environ.get("DATABASE_URL")
        or ""
    ).strip()
    if not raw:
        return f"sqlite:///{(INSTANCE_DIR / 'lendledger.db').as_posix()}"
    if raw.startswith("postgres://"):
        raw = "postgresql://" + raw[len("postgres://") :]
    if raw.startswith("postgresql://"):
        return "postgresql+psycopg://" + raw[len("postgresql://") :]
    return raw


class Config:
    """Base configuration shared across development and production."""

    ENV = os.environ.get("LENDLEDGER_ENV", "development").lower()
    IS_PRODUCTION = ENV == "production"

    SECRET_KEY = (
        os.environ.get("LENDLEDGER_SECRET_KEY")
        or os.environ.get("SECRET_KEY")
        or _load_or_create_dev_secret(INSTANCE_DIR / ".secret_key")
    )

    SQLALCHEMY_DATABASE_URI = _resolve_database_url()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 300,
    }

    # Limit request bodies to 1 MB to protect against large-payload DoS.
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024

    # Hardened session cookie flags (OWASP Session Management).
    SESSION_COOKIE_NAME = "lendledger_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = IS_PRODUCTION or (
        os.environ.get("LENDLEDGER_COOKIE_SECURE", "false").lower() == "true"
    )
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)

    # Disable Werkzeug/Flask debug leaks in production.
    DEBUG = False
    TESTING = False

    # Google OAuth client IDs allowed for mobile Google Sign-In id_token audience checks.
    GOOGLE_CLIENT_IDS = tuple(
        cid.strip()
        for cid in (
            os.environ.get("LENDLEDGER_GOOGLE_CLIENT_IDS", "").split(",")
            + [
                os.environ.get("GOOGLE_WEB_CLIENT_ID", ""),
                os.environ.get("GOOGLE_ANDROID_CLIENT_ID", ""),
                os.environ.get("GOOGLE_IOS_CLIENT_ID", ""),
            ]
        )
        if cid and cid.strip()
    )


class TestConfig(Config):
    """Isolated in-memory database configuration for automated tests."""

    TESTING = True
    SECRET_KEY = "test-only-ephemeral-secret-key-not-for-production-32bytes"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SESSION_COOKIE_SECURE = False
