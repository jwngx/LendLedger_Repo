"""SQLAlchemy database models for LendLedger.

Defines four relational tables:
- User: Registered accounts with scrypt password hashes and unique @tags.
- Loan: Money lent from a lender to a tagged friend (registered or offline).
- Repayment: Individual partial/full repayment entries linked to a Loan.
- Notification: Persistent alerts for tags, repayments, claims, and due dates.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import CheckConstraint, event
from sqlalchemy.engine import Engine

db = SQLAlchemy()


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record) -> None:
    """Enforce foreign-key constraints on SQLite connections only."""
    if not type(dbapi_connection).__module__.startswith("sqlite3"):
        return
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(db.Model):
    """Registered user account."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(24), unique=True, nullable=False, index=True)
    display_name = db.Column(db.String(60), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    auth_provider = db.Column(db.String(20), nullable=False, default="password")
    has_password = db.Column(db.Boolean, nullable=False, default=True)
    google_sub = db.Column(db.String(128), unique=True, nullable=True, index=True)
    avatar_data = db.Column(db.Text, nullable=True)
    session_version = db.Column(db.Integer, nullable=False, default=1)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    loans_lent = db.relationship(
        "Loan",
        foreign_keys="Loan.lender_id",
        back_populates="lender",
        cascade="all, delete-orphan",
    )
    loans_borrowed = db.relationship(
        "Loan",
        foreign_keys="Loan.borrower_id",
        back_populates="borrower",
    )
    notifications = db.relationship(
        "Notification",
        back_populates="user",
        cascade="all, delete-orphan",
    )

    def to_public_summary(self) -> dict:
        """Safe minimal representation for tagging autocomplete."""
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "avatar_url": self.avatar_data,
        }

    def to_profile(self) -> dict:
        """Authenticated user's own profile (excludes password_hash)."""
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "email": self.email,
            "avatar_url": self.avatar_data,
            "auth_provider": self.auth_provider,
            "has_password": self.has_password,
            "created_at": self.created_at.isoformat(),
        }


class Loan(db.Model):
    """A tracked loan between a lender and a tagged friend."""

    __tablename__ = "loans"
    __table_args__ = (
        CheckConstraint("amount_cents > 0", name="ck_loan_positive_amount"),
        CheckConstraint("paid_cents >= 0", name="ck_loan_nonneg_paid"),
        CheckConstraint("paid_cents <= amount_cents", name="ck_loan_paid_lte_amount"),
    )

    id = db.Column(db.Integer, primary_key=True)
    lender_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    borrower_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    friend_name = db.Column(db.String(60), nullable=False)
    friend_tag = db.Column(db.String(24), nullable=True)

    title = db.Column(db.String(80), nullable=False)
    notes = db.Column(db.String(400), nullable=False, default="")
    currency = db.Column(db.String(3), nullable=False, default="INR")

    # Money stored in integer minor units (e.g. paise / cents) to avoid float error.
    amount_cents = db.Column(db.Integer, nullable=False)
    paid_cents = db.Column(db.Integer, nullable=False, default=0)

    lent_date = db.Column(db.Date, nullable=False)
    due_date = db.Column(db.Date, nullable=False)
    settled_at = db.Column(db.DateTime(timezone=True), nullable=True)

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    lender = db.relationship("User", foreign_keys=[lender_id], back_populates="loans_lent")
    borrower = db.relationship("User", foreign_keys=[borrower_id], back_populates="loans_borrowed")
    repayments = db.relationship(
        "Repayment",
        back_populates="loan",
        cascade="all, delete-orphan",
        order_by="Repayment.paid_date.desc(), Repayment.id.desc()",
    )

    @property
    def remaining_cents(self) -> int:
        return max(0, self.amount_cents - self.paid_cents)

    def computed_status(self, today: date | None = None) -> str:
        """Compute current loan status from payment progress and due date."""
        if self.paid_cents >= self.amount_cents:
            return "paid"
        ref_day = today or date.today()
        if self.due_date < ref_day:
            return "overdue"
        if self.paid_cents > 0:
            return "partial"
        return "pending"

    def to_dict(self, viewer_id: int, include_repayments: bool = False) -> dict:
        """Serialize loan safely for either the lender or tagged borrower."""
        today = date.today()
        status = self.computed_status(today)
        days_delta = (self.due_date - today).days
        payload = {
            "id": self.id,
            "role": "lender" if self.lender_id == viewer_id else "borrower",
            "lender": self.lender.to_public_summary(),
            "borrower": self.borrower.to_public_summary() if self.borrower else None,
            "friend_name": self.friend_name,
            "friend_tag": self.borrower.username if self.borrower else self.friend_tag,
            "title": self.title,
            "notes": self.notes,
            "currency": self.currency,
            "amount_cents": self.amount_cents,
            "paid_cents": self.paid_cents,
            "remaining_cents": self.remaining_cents,
            "lent_date": self.lent_date.isoformat(),
            "due_date": self.due_date.isoformat(),
            "days_until_due": days_delta,
            "status": status,
            "settled_at": self.settled_at.isoformat() if self.settled_at else None,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }
        if include_repayments:
            payload["repayments"] = [r.to_dict() for r in self.repayments]
        return payload


class Repayment(db.Model):
    """An individual repayment recorded against a Loan."""

    __tablename__ = "repayments"
    __table_args__ = (
        CheckConstraint("amount_cents > 0", name="ck_repayment_positive_amount"),
    )

    id = db.Column(db.Integer, primary_key=True)
    loan_id = db.Column(
        db.Integer, db.ForeignKey("loans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recorded_by_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    amount_cents = db.Column(db.Integer, nullable=False)
    paid_date = db.Column(db.Date, nullable=False)
    note = db.Column(db.String(200), nullable=False, default="")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    loan = db.relationship("Loan", back_populates="repayments")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "loan_id": self.loan_id,
            "amount_cents": self.amount_cents,
            "paid_date": self.paid_date.isoformat(),
            "note": self.note,
            "created_at": self.created_at.isoformat(),
        }


class Notification(db.Model):
    """In-app notification delivered to a user."""

    __tablename__ = "notifications"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    loan_id = db.Column(
        db.Integer, db.ForeignKey("loans.id", ondelete="CASCADE"), nullable=True, index=True
    )
    kind = db.Column(db.String(32), nullable=False)
    title = db.Column(db.String(100), nullable=False)
    message = db.Column(db.String(280), nullable=False)
    dedup_key = db.Column(db.String(120), unique=True, nullable=True)
    is_read = db.Column(db.Boolean, nullable=False, default=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    user = db.relationship("User", back_populates="notifications")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "loan_id": self.loan_id,
            "kind": self.kind,
            "title": self.title,
            "message": self.message,
            "is_read": self.is_read,
            "created_at": self.created_at.isoformat(),
        }


class RefreshToken(db.Model):
    """Hashed rotating refresh token for mobile JWT sessions."""

    __tablename__ = "refresh_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    jti = db.Column(db.String(64), unique=True, nullable=False, index=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    revoked = db.Column(db.Boolean, nullable=False, default=False, index=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)


class PushToken(db.Model):
    """Registered Expo push token per mobile device."""

    __tablename__ = "push_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token = db.Column(db.String(160), unique=True, nullable=False)
    platform = db.Column(db.String(16), nullable=False, default="unknown")
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )
