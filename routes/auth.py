"""Authentication, account management, CSRF, and friend-tag search routes."""

from __future__ import annotations

from flask import Blueprint, g, jsonify, request, session
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from models import RefreshToken, User, db
from security import (
    ValidationError,
    get_or_create_csrf_token,
    hash_password,
    login_required,
    rate_limit,
    require_csrf,
    require_json_object,
    rotate_csrf_token,
    validate_display_name,
    validate_email,
    validate_password_strength,
    validate_username,
    verify_dummy_password,
    verify_password,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")
users_bp = Blueprint("users", __name__, url_prefix="/api/users")


@auth_bp.get("/csrf")
def get_csrf():
    """Issue or return the session CSRF token."""
    return jsonify({"csrf_token": get_or_create_csrf_token()})


@auth_bp.post("/register")
@require_csrf
@rate_limit("auth_register", limit=12, window_seconds=60)
def register():
    """Create a new user account with scrypt password hashing and session rotation."""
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
    )
    db.session.add(user)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Account with this tag or email already exists."}), 409

    # Rotate session and CSRF token to prevent session fixation.
    session.clear()
    session.permanent = True
    session["user_id"] = user.id
    session["session_version"] = user.session_version
    csrf_token = rotate_csrf_token()

    return jsonify({"user": user.to_profile(), "csrf_token": csrf_token}), 201


@auth_bp.post("/login")
@require_csrf
@rate_limit("auth_login", limit=15, window_seconds=60)
def login():
    """Authenticate by @tag or email with constant-time timing mitigation."""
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

    session.clear()
    session.permanent = True
    session["user_id"] = user.id
    session["session_version"] = user.session_version
    csrf_token = rotate_csrf_token()

    return jsonify({"user": user.to_profile(), "csrf_token": csrf_token})


@auth_bp.post("/logout")
@require_csrf
def logout():
    """Clear the authenticated session and rotate CSRF token."""
    session.clear()
    csrf_token = rotate_csrf_token()
    return jsonify({"ok": True, "csrf_token": csrf_token})


@auth_bp.get("/me")
@login_required
def me():
    """Return the currently authenticated user's profile."""
    return jsonify({"user": g.current_user.to_profile(), "csrf_token": get_or_create_csrf_token()})


@auth_bp.post("/avatar")
@login_required
@require_csrf
@rate_limit("auth_avatar", limit=15, window_seconds=60)
def update_avatar():
    """Update or clear the authenticated user's profile picture."""
    try:
        data = require_json_object()
        raw = data.get("avatar_data")
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    if raw is None or raw == "":
        g.current_user.avatar_data = None
        db.session.commit()
        return jsonify({"user": g.current_user.to_profile()})

    if not isinstance(raw, str):
        return jsonify({"error": "Invalid avatar payload."}), 400
    cleaned = raw.strip()
    if len(cleaned) > 350_000:
        return jsonify({"error": "Profile picture is too large (max ~250 KB)."}), 400
    if not cleaned.startswith(("data:image/jpeg;base64,", "data:image/png;base64,", "data:image/webp;base64,")):
        return jsonify({"error": "Profile picture must be a JPEG, PNG, or WebP image."}), 400

    g.current_user.avatar_data = cleaned
    db.session.commit()
    return jsonify({"user": g.current_user.to_profile()})


@auth_bp.post("/change-password")
@login_required
@require_csrf
@rate_limit("auth_change_pw", limit=6, window_seconds=300)
def change_password():
    """Change password and invalidate all prior sessions via session_version."""
    try:
        data = require_json_object()
        current_pw = data.get("current_password")
        new_pw = data.get("new_password")
        if not isinstance(current_pw, str) or not current_pw:
            raise ValidationError("Current password is required.")
        validate_password_strength(new_pw, username=g.current_user.username)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    if not g.current_user.has_password:
        return jsonify({"error": "Google-managed accounts do not have a local password to change."}), 400

    if not verify_password(g.current_user.password_hash, current_pw):
        return jsonify({"error": "Current password is incorrect."}), 401

    g.current_user.password_hash = hash_password(new_pw)
    g.current_user.session_version += 1
    RefreshToken.query.filter_by(user_id=g.current_user.id, revoked=False).update(
        {"revoked": True}
    )
    db.session.commit()

    session["session_version"] = g.current_user.session_version
    csrf_token = rotate_csrf_token()
    return jsonify({"ok": True, "csrf_token": csrf_token})


@users_bp.get("/search")
@login_required
@rate_limit("users_search", limit=40, window_seconds=60)
def search_users():
    """Search registered friends by @tag or display name for loan tagging."""
    raw_q = (request.args.get("q") or "").strip().lstrip("@").lower()
    if len(raw_q) < 2:
        return jsonify({"users": []})

    # Escape SQL LIKE wildcards so '%' or '_' cannot broaden prefix searches.
    escaped = raw_q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = f"%{escaped}%"

    matches = (
        User.query.filter(
            User.id != g.current_user.id,
            or_(
                User.username.ilike(pattern, escape="\\"),
                User.display_name.ilike(pattern, escape="\\"),
            ),
        )
        .order_by(User.username.asc())
        .limit(8)
        .all()
    )
    return jsonify({"users": [u.to_public_summary() for u in matches]})
