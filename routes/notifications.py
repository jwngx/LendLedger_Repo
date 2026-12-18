"""Notification creation, due-date sync, and read-status routes."""

from __future__ import annotations

from datetime import date

from flask import Blueprint, g, jsonify
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from models import Loan, Notification, db
from security import login_required, require_csrf

notifications_bp = Blueprint("notifications", __name__, url_prefix="/api/notifications")


def format_money(cents: int, currency: str) -> str:
    """Format integer minor units cleanly for notification text."""
    symbols = {"INR": "₹", "USD": "$", "EUR": "€", "GBP": "£"}
    sym = symbols.get(currency, f"{currency} ")
    return f"{sym}{cents / 100:,.2f}"


def create_notification(
    user_id: int,
    kind: str,
    title: str,
    message: str,
    loan_id: int | None = None,
    dedup_key: str | None = None,
) -> Notification | None:
    """Persist a notification, quietly skipping if dedup_key already exists."""
    if dedup_key:
        existing = Notification.query.filter_by(dedup_key=dedup_key).first()
        if existing is not None:
            return None

    notif = Notification(
        user_id=user_id,
        loan_id=loan_id,
        kind=kind[:32],
        title=title[:100],
        message=message[:280],
        dedup_key=dedup_key,
    )
    try:
        with db.session.begin_nested():
            db.session.add(notif)
            db.session.flush()
    except IntegrityError:
        return None
    return notif


def sync_due_notifications_for_user(user_id: int) -> None:
    """Generate once-per-day due-soon and overdue notifications for active loans."""
    today = date.today()
    active_loans = Loan.query.filter(
        Loan.paid_cents < Loan.amount_cents,
        or_(Loan.lender_id == user_id, Loan.borrower_id == user_id),
    ).all()

    created_any = False
    for loan in active_loans:
        delta = (loan.due_date - today).days
        if delta > 1:
            continue

        remaining_str = format_money(loan.remaining_cents, loan.currency)
        is_lender = loan.lender_id == user_id
        other_name = (
            f"@{loan.borrower.username}"
            if (is_lender and loan.borrower)
            else (loan.friend_name if is_lender else f"@{loan.lender.username}")
        )

        if delta < 0:
            days_late = abs(delta)
            status_tag = "overdue"
            title = f"Overdue: {loan.title}"
            if is_lender:
                msg = (
                    f"{other_name} owes {remaining_str} ({days_late} day"
                    f"{'s' if days_late != 1 else ''} past due date {loan.due_date.isoformat()})."
                )
            else:
                msg = (
                    f"You owe {other_name} {remaining_str} ({days_late} day"
                    f"{'s' if days_late != 1 else ''} past due date {loan.due_date.isoformat()})."
                )
        elif delta == 0:
            status_tag = "due_today"
            title = f"Due Today: {loan.title}"
            msg = (
                f"{other_name} is due to return {remaining_str} today."
                if is_lender
                else f"Repayment of {remaining_str} to {other_name} is due today."
            )
        else:
            status_tag = "due_tomorrow"
            title = f"Due Tomorrow: {loan.title}"
            msg = (
                f"{other_name} is due to return {remaining_str} tomorrow."
                if is_lender
                else f"Repayment of {remaining_str} to {other_name} is due tomorrow."
            )

        dedup_key = f"due:{loan.id}:{user_id}:{today.isoformat()}:{status_tag}"
        if create_notification(
            user_id=user_id,
            kind=status_tag,
            title=title,
            message=msg,
            loan_id=loan.id,
            dedup_key=dedup_key,
        ):
            created_any = True

    if created_any:
        db.session.commit()


@notifications_bp.get("")
@login_required
def list_notifications():
    """Return the authenticated user's notifications and unread count."""
    sync_due_notifications_for_user(g.current_user.id)
    items = (
        Notification.query.filter_by(user_id=g.current_user.id)
        .order_by(Notification.created_at.desc(), Notification.id.desc())
        .limit(50)
        .all()
    )
    unread_count = Notification.query.filter_by(
        user_id=g.current_user.id, is_read=False
    ).count()
    return jsonify(
        {
            "notifications": [n.to_dict() for n in items],
            "unread_count": unread_count,
        }
    )


@notifications_bp.post("/<int:notif_id>/read")
@login_required
@require_csrf
def mark_notification_read(notif_id: int):
    """Mark a single notification belonging to the current user as read."""
    notif = db.session.get(Notification, notif_id)
    if notif is None or notif.user_id != g.current_user.id:
        return jsonify({"error": "Notification not found."}), 404

    if not notif.is_read:
        notif.is_read = True
        db.session.commit()
    return jsonify({"notification": notif.to_dict()})


@notifications_bp.post("/read-all")
@login_required
@require_csrf
def mark_all_read():
    """Mark all unread notifications for the current user as read."""
    Notification.query.filter_by(user_id=g.current_user.id, is_read=False).update(
        {"is_read": True}
    )
    db.session.commit()
    return jsonify({"ok": True})
