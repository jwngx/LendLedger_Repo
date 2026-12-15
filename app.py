"""LendLedger Flask application factory, security headers, and error handlers."""

from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, jsonify, render_template, request
from sqlalchemy import text
from werkzeug.exceptions import HTTPException

from config import Config
from models import db
from routes.auth import auth_bp, users_bp
from routes.loans import loans_bp
from routes.mobile_auth import mobile_auth_bp
from routes.notifications import notifications_bp
from security import get_or_create_csrf_token


def _ensure_user_schema() -> None:
    """Idempotently add newer User columns to existing SQLite databases."""
    if db.engine.dialect.name != "sqlite":
        return
    cols = {
        row[1]
        for row in db.session.execute(text("PRAGMA table_info(users)")).fetchall()
    }
    if "auth_provider" not in cols:
        db.session.execute(
            text("ALTER TABLE users ADD COLUMN auth_provider VARCHAR(20) NOT NULL DEFAULT 'password'")
        )
    if "has_password" not in cols:
        db.session.execute(
            text("ALTER TABLE users ADD COLUMN has_password BOOLEAN NOT NULL DEFAULT 1")
        )
    if "google_sub" not in cols:
        db.session.execute(
            text("ALTER TABLE users ADD COLUMN google_sub VARCHAR(128)")
        )
    if "avatar_data" not in cols:
        db.session.execute(
            text("ALTER TABLE users ADD COLUMN avatar_data TEXT")
        )
    db.session.execute(
        text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_google_sub ON users (google_sub)")
    )
    db.session.commit()


def create_app(config_class: type[Config] = Config) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(
        __name__,
        instance_path=str(Path(__file__).resolve().parent / "instance"),
        template_folder="templates",
        static_folder="static",
    )
    app.config.from_object(config_class)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    with app.app_context():
        db.create_all()
        _ensure_user_schema()

    app.register_blueprint(auth_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(loans_bp)
    app.register_blueprint(mobile_auth_bp)
    app.register_blueprint(notifications_bp)

    @app.get("/")
    def index():
        """Serve the modern single-page dashboard shell with a session CSRF token."""
        return render_template("index.html", csrf_token=get_or_create_csrf_token())

    @app.get("/privacy")
    def privacy_policy():
        """Serve the public Privacy Policy page required for Google Play Store."""
        return render_template("privacy.html")

    @app.get("/account-deletion")
    def account_deletion_info():
        """Serve the public Account & Data Deletion page required by Google Play."""
        return render_template("account_deletion.html")

    @app.get("/api/health")
    def health():
        """Simple liveness endpoint."""
        return jsonify({"status": "ok", "app": "LendLedger"})

    @app.after_request
    def apply_security_headers(response):
        """Attach OWASP-recommended security headers to every HTTP response."""
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

        if app.config.get("IS_PRODUCTION"):
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )

        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"

        return response

    @app.errorhandler(HTTPException)
    def handle_http_exception(err: HTTPException):
        """Return safe JSON errors for API paths without leaking tracebacks."""
        if request.path.startswith("/api/"):
            return jsonify({"error": err.description or "Request error."}), err.code
        return err

    @app.errorhandler(Exception)
    def handle_unexpected_exception(_err: Exception):
        """Catch unhandled server errors without exposing internal details."""
        app.logger.exception("Unhandled error on %s", request.path)
        if request.path.startswith("/api/"):
            return jsonify({"error": "An unexpected internal error occurred."}), 500
        return "Internal Server Error", 500

    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("LENDLEDGER_HOST", "127.0.0.1")
    port = int(os.environ.get("LENDLEDGER_PORT", "5000"))
    app.run(host=host, port=port, debug=False)
