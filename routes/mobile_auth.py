"""Mobile JWT authentication routes (short-lived access + rotating refresh tokens, Google OAuth, account deletion)."""

from __future__ import annotations

import json
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, g, jsonify, request, session
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from models import PushToken, RefreshToken, User, db
from security import (
    ValidationError,
    create_jwt,
    decode_jwt,
    hash_password,
    hash_token_sha256,
    login_required,
    rate_limit,
    require_json_object,
    validate_display_name,
    validate_email,
    validate_password_strength,
    validate_username,
    verify_dummy_password,
    verify_password,
)

mobile_auth_bp = Blueprint("mobile_auth", __name__, url_prefix="/api/mobile/auth")

ACCESS_TTL_SECONDS = 15 * 60
REFRESH_TTL_SECONDS = 14 * 24 * 60 * 60
GOOGLE_ISSUERS = {"https://accounts.google.com", "accounts.google.com"}


def _issue_token_pair(user: User) -> tuple[str, str]:
    """Create a short-lived access JWT and a persisted, rotating refresh JWT."""
    jti = secrets.token_urlsafe(24)
    access_token = create_jwt(
        user_id=user.id,
        session_version=user.session_version,
        token_type="access",
        ttl_seconds=ACCESS_TTL_SECONDS,
    )
    refresh_token = create_jwt(
        user_id=user.id,
        session_version=user.session_version,
        token_type="refresh",
        ttl_seconds=REFRESH_TTL_SECONDS,
        jti=jti,
    )
    record = RefreshToken(
        user_id=user.id,
        jti=jti,
        token_hash=hash_token_sha256(refresh_token),
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=REFRESH_TTL_SECONDS),
    )
    db.session.add(record)
    db.session.commit()
    return access_token, refresh_token


def _fetch_json_https(url: str, headers: dict[str, str] | None = None) -> dict:
    """Fetch JSON over HTTPS with a short timeout."""
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            raw = resp.read().decode("utf-8")
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
    except (urllib.error.URLError, TimeoutError, ValueError):
        pass
    raise ValidationError("Could not verify Google sign-in token. Please try again.")


def _verify_google_identity(
    id_token: str | None,
    access_token: str | None,
    allowed_client_ids: tuple[str, ...],
) -> dict[str, str]:
    """Verify a Google id_token or access_token and return normalized identity fields."""
    if isinstance(id_token, str) and id_token.strip():
        qs = urllib.parse.urlencode({"id_token": id_token.strip()})
        info = _fetch_json_https(f"https://oauth2.googleapis.com/tokeninfo?{qs}")
        iss = str(info.get("iss") or "")
        if iss and iss not in GOOGLE_ISSUERS:
            raise ValidationError("Invalid Google token issuer.")
        aud = str(info.get("aud") or "")
        if allowed_client_ids and aud not in allowed_client_ids:
            raise ValidationError("Google token audience does not match this app.")
    elif isinstance(access_token, str) and access_token.strip():
        info = _fetch_json_https(
            "https://www.googleapis.com/oauth2/v3/userinfo",
            headers={"Authorization": f"Bearer {access_token.strip()}"},
        )
    else:
        raise ValidationError("A Google id_token or access_token is required.")

    sub = str(info.get("sub") or "").strip()
    email_raw = str(info.get("email") or "").strip()
    verified_raw = info.get("email_verified")
    email_verified = verified_raw is True or str(verified_raw).lower() == "true"

    if not sub or not email_raw:
        raise ValidationError("Google account profile is incomplete.")
    if not email_verified:
        raise ValidationError("Your Google email address must be verified.")

    email = validate_email(email_raw)
    name_raw = str(info.get("name") or "").strip() or email.split("@", 1)[0]
    cleaned_name = re.sub(r"\s+", " ", name_raw)[:60].strip()
    if len(cleaned_name) < 2:
        cleaned_name = "LendLedger User"

    return {
        "sub": sub,
        "email": email,
        "display_name": cleaned_name,
    }


def _generate_unique_username(email: str, display_name: str) -> str:
    """Create a valid, unique @username tag for first-time Google Sign-In users."""
    seed = re.sub(r"[^a-z0-9_]", "_", email.split("@", 1)[0].lower())
    seed = re.sub(r"_+", "_", seed).strip("_")
    if len(seed) < 3:
        seed = re.sub(r"[^a-z0-9_]", "_", display_name.lower()).strip("_")
    if len(seed) < 3:
        seed = "user"
    base = seed[:18]

    candidate = base
    for _ in range(12):
        if User.query.filter_by(username=candidate).first() is None:
            return candidate
        suffix = secrets.randbelow(9000) + 1000
        candidate = f"{base[:19]}_{suffix}"
    return f"u_{secrets.token_hex(4)}"


@mobile_auth_bp.post("/register")
@rate_limit("mobile_register", limit=12, window_seconds=60)
def mobile_register():
    """Register a mobile user and issue initial access + refresh tokens."""
    try:
        data = require_json_object()
        username = validate_username(data.get("username"))
        display_name = validate_display_name(data.get("display_name"))
        email = validate_email(data.get("email"))
        password = validate_password_strength(data.get("password"), username=username)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    existing = User.query.filter(
        or_(User.username == username, User.email == email)
    ).first()
    if existing is not None:
        if existing.username == username:
            return jsonify({"error": f"Tag @{username} is already taken."}), 409
        return jsonify({"error": "An account with that email already exists."}), 409

    user = User(
        username=username,
        display_name=display_name,
        email=email,
        password_hash=hash_password(password),
        auth_provider="password",
        has_password=True,
    )
    db.session.add(user)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Account with this tag or email already exists."}), 409

    access_token, refresh_token = _issue_token_pair(user)
    return (
        jsonify(
            {
                "user": user.to_profile(),
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_in": ACCESS_TTL_SECONDS,
            }
        ),
        201,
    )


@mobile_auth_bp.post("/login")
@rate_limit("mobile_login", limit=15, window_seconds=60)
def mobile_login():
    """Authenticate a mobile user with constant-time timing mitigation."""
    try:
        data = require_json_object()
        identifier_raw = data.get("identifier")
        password = data.get("password")
        if not isinstance(identifier_raw, str) or not identifier_raw.strip():
            raise ValidationError("Username tag or email is required.")
        if not isinstance(password, str) or not password:
            raise ValidationError("Password is required.")
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    ident = identifier_raw.strip().lstrip("@").lower()
    user = User.query.filter(
        or_(User.username == ident, User.email == identifier_raw.strip().lower())
    ).first()

    if user is None:
        verify_dummy_password(password)
        return jsonify({"error": "Invalid tag/email or password."}), 401

    if not user.has_password:
        return jsonify({"error": "This account uses Google Sign-In. Please continue with Google."}), 401

    if not verify_password(user.password_hash, password):
        return jsonify({"error": "Invalid tag/email or password."}), 401

    access_token, refresh_token = _issue_token_pair(user)
    return jsonify(
        {
            "user": user.to_profile(),
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_in": ACCESS_TTL_SECONDS,
        }
    )


@mobile_auth_bp.post("/google")
@rate_limit("mobile_google_auth", limit=15, window_seconds=60)
def mobile_google_auth():
    """Sign in or create an account via verified Google OAuth credentials."""
    try:
        data = require_json_object()
        allowed_clients = tuple(current_app.config.get("GOOGLE_CLIENT_IDS") or ())
        identity = _verify_google_identity(
            data.get("id_token"),
            data.get("access_token"),
            allowed_clients,
        )
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    sub = identity["sub"]
    email = identity["email"]
    display_name = identity["display_name"]

    user = User.query.filter_by(google_sub=sub).first()
    if user is None:
        user = User.query.filter_by(email=email).first()
        if user is not None:
            user.google_sub = sub
            db.session.commit()

    if user is None:
        username = _generate_unique_username(email, display_name)
        user = User(
            username=username,
            display_name=display_name,
            email=email,
            password_hash=hash_password(secrets.token_urlsafe(32)),
            auth_provider="google",
            has_password=False,
            google_sub=sub,
        )
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return jsonify({"error": "Could not complete Google account setup. Please retry."}), 409

    access_token, refresh_token = _issue_token_pair(user)
    return jsonify(
        {
            "user": user.to_profile(),
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_in": ACCESS_TTL_SECONDS,
        }
    )


@mobile_auth_bp.post("/refresh")
@rate_limit("mobile_refresh", limit=30, window_seconds=60)
def mobile_refresh():
    """Rotate refresh token; revoke all user refresh tokens if a revoked token is replayed."""
    try:
        data = require_json_object()
        token = data.get("refresh_token")
        if not isinstance(token, str) or not token:
            raise ValidationError("Refresh token is required.")
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    payload = decode_jwt(token, expected_type="refresh")
    if payload is None:
        return jsonify({"error": "Invalid or expired refresh token."}), 401

    jti = payload.get("jti")
    if not isinstance(jti, str):
        return jsonify({"error": "Invalid refresh token."}), 401

    stored = RefreshToken.query.filter_by(jti=jti).first()
    if stored is None or stored.token_hash != hash_token_sha256(token):
        return jsonify({"error": "Refresh token not recognized."}), 401

    if stored.revoked:
        # Replay detected: revoke every active refresh token for this user.
        RefreshToken.query.filter_by(user_id=stored.user_id, revoked=False).update(
            {"revoked": True}
        )
        db.session.commit()
        return jsonify({"error": "Refresh token reuse detected. Please sign in again."}), 401

    user = db.session.get(User, stored.user_id)
    if user is None or user.session_version != payload.get("sver"):
        stored.revoked = True
        db.session.commit()
        return jsonify({"error": "Session expired. Please sign in again."}), 401

    stored.revoked = True
    db.session.flush()
    access_token, new_refresh = _issue_token_pair(user)
    return jsonify(
        {
            "access_token": access_token,
            "refresh_token": new_refresh,
            "expires_in": ACCESS_TTL_SECONDS,
        }
    )


@mobile_auth_bp.post("/logout")
def mobile_logout():
    """Revoke the submitted refresh token server-side."""
    data = request.get_json(silent=True)
    token = data.get("refresh_token") if isinstance(data, dict) else None
    if isinstance(token, str) and token:
        token_hash = hash_token_sha256(token)
        stored = RefreshToken.query.filter_by(token_hash=token_hash).first()
        if stored is not None and not stored.revoked:
            stored.revoked = True
            db.session.commit()
    return jsonify({"ok": True})


@mobile_auth_bp.delete("/account")
@login_required
@rate_limit("mobile_delete_account", limit=5, window_seconds=300)
def delete_mobile_account():
    """Permanently delete the authenticated user's account and associated tokens/data."""
    user = g.current_user
    RefreshToken.query.filter_by(user_id=user.id).delete()
    PushToken.query.filter_by(user_id=user.id).delete()
    db.session.delete(user)
    db.session.commit()
    session.clear()
    return jsonify({"ok": True})


@mobile_auth_bp.post("/push-token")
@login_required
@rate_limit("mobile_push", limit=20, window_seconds=60)
def register_push_token():
    """Associate an Expo push token with the authenticated mobile device."""
    try:
        data = require_json_object()
        token = data.get("token")
        platform = str(data.get("platform") or "unknown").lower()[:16]
        if not isinstance(token, str) or not (
            token.startswith("ExponentPushToken[") or token.startswith("ExpoPushToken[")
        ):
            raise ValidationError("Invalid Expo push token format.")
        if len(token) > 160:
            raise ValidationError("Push token is too long.")
        if platform not in {"ios", "android", "unknown"}:
            platform = "unknown"
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    existing = PushToken.query.filter_by(token=token).first()
    if existing is not None:
        existing.user_id = g.current_user.id
        existing.platform = platform
    else:
        db.session.add(
            PushToken(user_id=g.current_user.id, token=token, platform=platform)
        )
    db.session.commit()
    return jsonify({"ok": True})
