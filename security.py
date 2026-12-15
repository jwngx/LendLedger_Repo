"""Security helpers: scrypt hashing, CSRF protection, rate limiting, and validation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from functools import wraps

from flask import current_app, g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from models import User, db

USERNAME_RE = re.compile(r"^[a-z0-9_]{3,24}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
ALLOWED_CURRENCIES = {"INR", "USD", "EUR", "GBP"}
MAX_AMOUNT_CENTS = 100_000_000_00  # 100,000,000.00 units

# Pre-computed dummy scrypt hash used to equalize login timing on unknown users.
_DUMMY_HASH = generate_password_hash("dummy-timing-equalizer-password", method="scrypt")


class ValidationError(ValueError):
    """Raised when client input fails validation rules."""


def hash_password(password: str) -> str:
    """Hash a plaintext password using memory-hard scrypt."""
    return generate_password_hash(password, method="scrypt")


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a password against its stored hash."""
    if not password_hash or not password:
        return False
    return check_password_hash(password_hash, password)


def verify_dummy_password(password: str) -> None:
    """Run scrypt verification on a dummy hash to prevent user-enumeration timing leaks."""
    check_password_hash(_DUMMY_HASH, password or "x")


def validate_username(raw: str) -> str:
    """Normalize and validate an @tag username."""
    if not isinstance(raw, str):
        raise ValidationError("Username tag is required.")
    cleaned = raw.strip().lstrip("@").lower()
    if not USERNAME_RE.match(cleaned):
        raise ValidationError(
            "Tag must be 3–24 characters using only lowercase letters, numbers, or underscores."
        )
    return cleaned


def validate_display_name(raw: str) -> str:
    """Validate a human display name."""
    if not isinstance(raw, str):
        raise ValidationError("Name is required.")
    cleaned = " ".join(raw.strip().split())
    if len(cleaned) < 2 or len(cleaned) > 60:
        raise ValidationError("Name must be between 2 and 60 characters.")
    return cleaned


def validate_email(raw: str) -> str:
    """Normalize and validate an email address."""
    if not isinstance(raw, str):
        raise ValidationError("Email is required.")
    cleaned = raw.strip().lower()
    if len(cleaned) > 120 or not EMAIL_RE.match(cleaned):
        raise ValidationError("Please provide a valid email address.")
    return cleaned


def validate_password_strength(password: str, username: str = "") -> str:
    """Enforce baseline password complexity and length caps against hashing DoS."""
    if not isinstance(password, str):
        raise ValidationError("Password is required.")
    if len(password) < 8:
        raise ValidationError("Password must be at least 8 characters long.")
    if len(password) > 128:
        raise ValidationError("Password must not exceed 128 characters.")
    has_letter = any(ch.isalpha() for ch in password)
    has_digit_or_symbol = any(ch.isdigit() or not ch.isalnum() for ch in password)
    if not (has_letter and has_digit_or_symbol):
        raise ValidationError(
            "Password must include at least one letter and one number or symbol."
        )
    if username and username.lower() in password.lower():
        raise ValidationError("Password should not contain your username tag.")
    return password


def validate_short_text(raw: str, field_name: str, min_len: int, max_len: int) -> str:
    """Validate and trim a bounded text field."""
    if not isinstance(raw, str):
        raise ValidationError(f"{field_name} must be text.")
    cleaned = raw.strip()
    if len(cleaned) < min_len or len(cleaned) > max_len:
        raise ValidationError(f"{field_name} must be {min_len}–{max_len} characters.")
    return cleaned


def validate_currency(raw: str | None) -> str:
    """Ensure currency code belongs to the supported allowlist."""
    if raw is None:
        return "INR"
    if not isinstance(raw, str):
        raise ValidationError("Invalid currency.")
    code = raw.strip().upper()
    if code not in ALLOWED_CURRENCIES:
        raise ValidationError(f"Currency must be one of: {', '.join(sorted(ALLOWED_CURRENCIES))}.")
    return code


def parse_amount_to_cents(raw) -> int:
    """Convert a decimal monetary amount to exact integer minor units."""
    if raw is None or isinstance(raw, bool):
        raise ValidationError("Amount is required.")
    try:
        dec = Decimal(str(raw).strip())
    except (InvalidOperation, ValueError):
        raise ValidationError("Amount must be a valid number.") from None

    if not dec.is_finite() or dec <= 0:
        raise ValidationError("Amount must be greater than zero.")

    cents_dec = (dec * Decimal("100")).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    cents = int(cents_dec)
    if cents <= 0 or cents > MAX_AMOUNT_CENTS:
        raise ValidationError("Amount is out of allowed range.")
    return cents


def parse_iso_date(raw: str, field_name: str) -> date:
    """Parse an ISO-8601 YYYY-MM-DD date string."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValidationError(f"{field_name} is required (YYYY-MM-DD).")
    try:
        return date.fromisoformat(raw.strip())
    except ValueError:
        raise ValidationError(f"{field_name} must be a valid date in YYYY-MM-DD format.") from None


def get_or_create_csrf_token() -> str:
    """Return the session-bound CSRF token, creating one if absent."""
    token = session.get("csrf_token")
    if not isinstance(token, str) or len(token) < 32:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def rotate_csrf_token() -> str:
    """Issue a fresh CSRF token after authentication state changes."""
    token = secrets.token_urlsafe(32)
    session["csrf_token"] = token
    return token


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    pad = "=" * ((4 - len(raw) % 4) % 4)
    return base64.urlsafe_b64decode(raw + pad)


def hash_token_sha256(token: str) -> str:
    """Hash a refresh token with SHA-256 before storing in the database."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_jwt(
    user_id: int,
    session_version: int,
    token_type: str,
    ttl_seconds: int,
    jti: str | None = None,
) -> str:
    """Create a pinned HS256 JWT without third-party algorithm-confusion pitfalls."""
    now_ts = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict = {
        "sub": str(user_id),
        "sver": session_version,
        "token_type": token_type,
        "iat": now_ts,
        "exp": now_ts + ttl_seconds,
    }
    if jti:
        payload["jti"] = jti

    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    secret = current_app.config["SECRET_KEY"].encode("utf-8")
    sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def decode_jwt(token: str, expected_type: str) -> dict | None:
    """Verify an HS256 JWT strictly (algorithm pinned, expiry enforced)."""
    if not isinstance(token, str) or token.count(".") != 2:
        return None
    try:
        h_b64, p_b64, s_b64 = token.split(".")
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        if not isinstance(header, dict) or header.get("alg") != "HS256" or header.get("typ") != "JWT":
            return None

        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        secret = current_app.config["SECRET_KEY"].encode("utf-8")
        expected_sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
        provided_sig = _b64url_decode(s_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None

        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        if payload.get("token_type") != expected_type:
            return None
        exp = payload.get("exp")
        if not isinstance(exp, int) or int(time.time()) >= exp:
            return None
        return payload
    except Exception:
        return None


def _extract_bearer_token() -> str | None:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:].strip()
    return token or None


def require_csrf(fn):
    """Validate X-CSRF-Token on cookie-authenticated mutations; exempt stateless Bearer requests."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        # Mobile API clients using Authorization: Bearer tokens are immune to browser CSRF
        # because browsers never automatically attach Authorization headers cross-site.
        if _extract_bearer_token() is not None and not session.get("user_id"):
            return fn(*args, **kwargs)

        expected = session.get("csrf_token")
        provided = request.headers.get("X-CSRF-Token", "")
        if (
            not isinstance(expected, str)
            or not isinstance(provided, str)
            or not expected
            or not hmac.compare_digest(expected, provided)
        ):
            return jsonify({"error": "Invalid or missing CSRF token. Please refresh and try again."}), 403
        return fn(*args, **kwargs)

    return wrapper


def require_json_object() -> dict:
    """Parse request body as a JSON object, rejecting malformed or non-dict payloads."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValidationError("Request body must be a valid JSON object.")
    return data


def login_required(fn):
    """Authenticate via either Bearer JWT (mobile) or hardened Flask session cookie (web)."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        bearer = _extract_bearer_token()
        if bearer is not None:
            payload = decode_jwt(bearer, expected_type="access")
            if payload is None:
                return jsonify({"error": "Invalid or expired access token."}), 401
            try:
                user_id = int(payload.get("sub", ""))
            except ValueError:
                return jsonify({"error": "Invalid access token."}), 401
            sess_ver = payload.get("sver")
            user = db.session.get(User, user_id)
            if user is None or not isinstance(sess_ver, int) or user.session_version != sess_ver:
                return jsonify({"error": "Session expired. Please sign in again."}), 401
            g.current_user = user
            g.auth_mode = "bearer"
            return fn(*args, **kwargs)

        user_id = session.get("user_id")
        sess_ver = session.get("session_version")
        if not isinstance(user_id, int) or not isinstance(sess_ver, int):
            return jsonify({"error": "Authentication required."}), 401

        user = db.session.get(User, user_id)
        if user is None or user.session_version != sess_ver:
            session.clear()
            return jsonify({"error": "Session expired. Please log in again."}), 401

        g.current_user = user
        g.auth_mode = "cookie"
        return fn(*args, **kwargs)

    return wrapper


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(bucket[0] + window_seconds - now) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets (used in tests)."""
        with self._lock:
            self._hits.clear()


rate_limiter = SlidingWindowRateLimiter()


def rate_limit(scope: str, limit: int, window_seconds: int):
    """Apply per-IP (or per-user when logged in) sliding-window rate limiting."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if current_app.config.get("DISABLE_RATE_LIMIT"):
                return fn(*args, **kwargs)
            current_u = getattr(g, "current_user", None)
            uid = current_u.id if current_u is not None else session.get("user_id")
            actor = f"u:{uid}" if isinstance(uid, int) else f"ip:{request.remote_addr or 'unknown'}"
            allowed, retry_after = rate_limiter.allow(
                f"{scope}:{actor}", limit=limit, window_seconds=window_seconds
            )
            if not allowed:
                resp = jsonify(
                    {"error": f"Too many requests. Please try again in {retry_after}s."}
                )
                resp.status_code = 429
                resp.headers["Retry-After"] = str(retry_after)
                return resp
            return fn(*args, **kwargs)

        return wrapper

    return decorator
