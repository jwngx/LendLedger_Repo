"""Loan CRUD, repayments, friend-tagging notifications, and analytics routes."""

from __future__ import annotations

from datetime import date

from flask import Blueprint, g, jsonify, request
from sqlalchemy import or_

from models import Loan, Repayment, User, db, utc_now
from routes.notifications import create_notification, format_money
from security import (
    ValidationError,
    login_required,
    rate_limit,
    require_csrf,
    require_json_object,
    validate_currency,
    validate_display_name,
    validate_short_text,
    validate_username,
    parse_amount_to_cents,
    parse_iso_date,
)

loans_bp = Blueprint("loans", __name__, url_prefix="/api/loans")


def _get_accessible_loan(loan_id: int, user_id: int) -> Loan | None:
    """Return loan only if viewer is its lender or tagged borrower (BOLA defense)."""
    loan = db.session.get(Loan, loan_id)
    if loan is None:
        return None
    if loan.lender_id != user_id and loan.borrower_id != user_id:
        return None
    return loan


def _compute_summary(loans: list[Loan], viewer_id: int) -> dict:
    """Build dashboard aggregate totals separated by currency and role."""
    today = date.today()
    lent_outstanding_by_currency: dict[str, int] = {}
    lent_repaid_by_currency: dict[str, int] = {}
    borrowed_outstanding_by_currency: dict[str, int] = {}
    overdue_count = 0
    active_lent_count = 0
    active_borrowed_count = 0
    settled_count = 0

    for loan in loans:
        status = loan.computed_status(today)
        cur = loan.currency
        if loan.lender_id == viewer_id:
            lent_repaid_by_currency[cur] = lent_repaid_by_currency.get(cur, 0) + loan.paid_cents
            if status == "paid":
                settled_count += 1
            else:
                active_lent_count += 1
                lent_outstanding_by_currency[cur] = (
                    lent_outstanding_by_currency.get(cur, 0) + loan.remaining_cents
                )
                if status == "overdue":
                    overdue_count += 1
        elif loan.borrower_id == viewer_id:
            if status == "paid":
                settled_count += 1
            else:
                active_borrowed_count += 1
                borrowed_outstanding_by_currency[cur] = (
                    borrowed_outstanding_by_currency.get(cur, 0) + loan.remaining_cents
                )
                if status == "overdue":
                    overdue_count += 1

    return {
        "lent_outstanding_by_currency": lent_outstanding_by_currency,
        "lent_repaid_by_currency": lent_repaid_by_currency,
        "borrowed_outstanding_by_currency": borrowed_outstanding_by_currency,
        "overdue_count": overdue_count,
        "active_lent_count": active_lent_count,
        "active_borrowed_count": active_borrowed_count,
        "settled_count": settled_count,
        "total_count": len(loans),
    }


@loans_bp.get("")
@login_required
def list_loans():
    """List loans involving the current user with optional role/status filtering."""
    me_id = g.current_user.id
    view = (request.args.get("view") or "all").strip().lower()
    search_q = (request.args.get("q") or "").strip().lower()

    all_loans = (
        Loan.query.filter(or_(Loan.lender_id == me_id, Loan.borrower_id == me_id))
        .order_by(Loan.due_date.asc(), Loan.id.desc())
        .all()
    )
    summary = _compute_summary(all_loans, me_id)

    today = date.today()
    filtered: list[Loan] = []
    for loan in all_loans:
        status = loan.computed_status(today)
        if view == "lent" and loan.lender_id != me_id:
            continue
        if view == "borrowed" and loan.borrower_id != me_id:
            continue
        if view == "overdue" and status != "overdue":
            continue
        if view == "settled" and status != "paid":
            continue

        if search_q:
            haystack = " ".join(
                filter(
                    None,
                    [
                        loan.title,
                        loan.notes,
                        loan.friend_name,
                        loan.friend_tag,
                        loan.lender.username,
                        loan.lender.display_name,
                        loan.borrower.username if loan.borrower else None,
                    ],
                )
            ).lower()
            if search_q not in haystack:
                continue
        filtered.append(loan)

    return jsonify(
        {
            "loans": [l.to_dict(viewer_id=me_id, include_repayments=False) for l in filtered],
            "summary": summary,
        }
    )


@loans_bp.post("")
@login_required
@require_csrf
@rate_limit("loans_create", limit=30, window_seconds=60)
def create_loan():
    """Create a new loan record and notify the tagged registered friend."""
    me = g.current_user
    try:
        data = require_json_object()
        title = validate_short_text(data.get("title"), "Reason / title", 2, 80)
        notes = validate_short_text(data.get("notes") or "", "Notes", 0, 400)
        currency = validate_currency(data.get("currency"))
        amount_cents = parse_amount_to_cents(data.get("amount"))
        lent_date = parse_iso_date(data.get("lent_date"), "Lent date")
        due_date = parse_iso_date(data.get("due_date"), "Expected return date")
        if due_date < lent_date:
            raise ValidationError("Expected return date cannot be earlier than lent date.")

        raw_tag = data.get("friend_tag")
        raw_name = data.get("friend_name")

        borrower: User | None = None
        friend_tag: str | None = None
        friend_name: str = ""

        if isinstance(raw_tag, str) and raw_tag.strip():
            friend_tag = validate_username(raw_tag)
            if friend_tag == me.username:
                raise ValidationError("You cannot tag yourself as the borrower.")
            borrower = User.query.filter_by(username=friend_tag).first()
            if borrower is not None:
                friend_name = borrower.display_name
            else:
                # Offline friend not registered yet; require a readable name.
                friend_name = (
                    validate_display_name(raw_name)
                    if isinstance(raw_name, str) and raw_name.strip()
                    else f"@{friend_tag}"
                )
        else:
            friend_name = validate_display_name(raw_name)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    loan = Loan(
        lender_id=me.id,
        borrower_id=borrower.id if borrower else None,
        friend_name=friend_name,
        friend_tag=friend_tag,
        title=title,
        notes=notes,
        currency=currency,
        amount_cents=amount_cents,
        paid_cents=0,
        lent_date=lent_date,
        due_date=due_date,
    )
    db.session.add(loan)
    db.session.flush()

    notified = False
    if borrower is not None:
        amt_str = format_money(amount_cents, currency)
        create_notification(
            user_id=borrower.id,
            kind="loan_tagged",
            title=f"@{me.username} tagged you in a loan",
            message=(
                f"@{me.username} recorded {amt_str} lent for '{title}' "
                f"on {lent_date.isoformat()}, due {due_date.isoformat()}."
            ),
            loan_id=loan.id,
        )
        notified = True

    db.session.commit()
    return (
        jsonify(
            {
                "loan": loan.to_dict(viewer_id=me.id, include_repayments=True),
                "borrower_notified": notified,
            }
        ),
        201,
    )


@loans_bp.get("/<int:loan_id>")
@login_required
def get_loan(loan_id: int):
    """Fetch a single loan and its repayment timeline (lender or tagged borrower only)."""
    loan = _get_accessible_loan(loan_id, g.current_user.id)
    if loan is None:
        return jsonify({"error": "Loan not found."}), 404
    return jsonify({"loan": loan.to_dict(viewer_id=g.current_user.id, include_repayments=True)})


@loans_bp.patch("/<int:loan_id>")
@login_required
@require_csrf
def update_loan(loan_id: int):
    """Update loan title, notes, or expected return date (lender only)."""
    me = g.current_user
    loan = _get_accessible_loan(loan_id, me.id)
    if loan is None:
        return jsonify({"error": "Loan not found."}), 404
    if loan.lender_id != me.id:
        return jsonify({"error": "Only the lender can edit this loan."}), 403

    try:
        data = require_json_object()
        changed_due = False
        if "title" in data:
            loan.title = validate_short_text(data["title"], "Reason / title", 2, 80)
        if "notes" in data:
            loan.notes = validate_short_text(data["notes"] or "", "Notes", 0, 400)
        if "due_date" in data:
            new_due = parse_iso_date(data["due_date"], "Expected return date")
            if new_due < loan.lent_date:
                raise ValidationError("Expected return date cannot be earlier than lent date.")
            if new_due != loan.due_date:
                loan.due_date = new_due
                changed_due = True
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    if changed_due and loan.borrower_id is not None:
        create_notification(
            user_id=loan.borrower_id,
            kind="loan_updated",
            title=f"Due date updated: {loan.title}",
            message=f"@{me.username} updated the expected return date to {loan.due_date.isoformat()}.",
            loan_id=loan.id,
        )

    db.session.commit()
    return jsonify({"loan": loan.to_dict(viewer_id=me.id, include_repayments=True)})


@loans_bp.delete("/<int:loan_id>")
@login_required
@require_csrf
def delete_loan(loan_id: int):
    """Delete a loan record (lender only) and notify linked borrower."""
    me = g.current_user
    loan = _get_accessible_loan(loan_id, me.id)
    if loan is None:
        return jsonify({"error": "Loan not found."}), 404
    if loan.lender_id != me.id:
        return jsonify({"error": "Only the lender can delete this loan."}), 403

    borrower_id = loan.borrower_id
    title = loan.title
    db.session.delete(loan)
    db.session.flush()

    if borrower_id is not None:
        create_notification(
            user_id=borrower_id,
            kind="loan_removed",
            title=f"Loan removed: {title}",
            message=f"@{me.username} removed the loan entry '{title}'.",
            loan_id=None,
        )

    db.session.commit()
    return jsonify({"ok": True})


@loans_bp.post("/<int:loan_id>/repayments")
@login_required
@require_csrf
@rate_limit("loans_repay", limit=40, window_seconds=60)
def record_repayment(loan_id: int):
    """Record a partial or full repayment against a loan (lender only)."""
    me = g.current_user
    loan = _get_accessible_loan(loan_id, me.id)
    if loan is None:
        return jsonify({"error": "Loan not found."}), 404
    if loan.lender_id != me.id:
        return jsonify({"error": "Only the lender can confirm and record repayments."}), 403
    if loan.remaining_cents <= 0:
        return jsonify({"error": "This loan is already fully settled."}), 400

    try:
        data = require_json_object()
        amount_cents = parse_amount_to_cents(data.get("amount"))
        if amount_cents > loan.remaining_cents:
            raise ValidationError(
                f"Repayment exceeds remaining balance of {format_money(loan.remaining_cents, loan.currency)}."
            )
        paid_date = (
            parse_iso_date(data["paid_date"], "Repayment date")
            if data.get("paid_date")
            else date.today()
        )
        if paid_date < loan.lent_date:
            raise ValidationError("Repayment date cannot be earlier than the lent date.")
        note = validate_short_text(data.get("note") or "", "Repayment note", 0, 200)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    repayment = Repayment(
        loan_id=loan.id,
        recorded_by_id=me.id,
        amount_cents=amount_cents,
        paid_date=paid_date,
        note=note,
    )
    db.session.add(repayment)
    loan.paid_cents += amount_cents
    if loan.paid_cents >= loan.amount_cents:
        loan.settled_at = utc_now()

    if loan.borrower_id is not None:
        paid_str = format_money(amount_cents, loan.currency)
        if loan.remaining_cents == 0:
            create_notification(
                user_id=loan.borrower_id,
                kind="loan_settled",
                title=f"Settled: {loan.title}",
                message=f"@{me.username} confirmed your final payment of {paid_str}. Loan settled!",
                loan_id=loan.id,
            )
        else:
            rem_str = format_money(loan.remaining_cents, loan.currency)
            create_notification(
                user_id=loan.borrower_id,
                kind="repayment_recorded",
                title=f"Payment recorded: {loan.title}",
                message=f"@{me.username} recorded {paid_str} repaid. Remaining: {rem_str}.",
                loan_id=loan.id,
            )

    db.session.commit()
    return jsonify({"loan": loan.to_dict(viewer_id=me.id, include_repayments=True)}), 201


@loans_bp.post("/<int:loan_id>/remind")
@login_required
@require_csrf
@rate_limit("loans_remind", limit=5, window_seconds=300)
def send_reminder(loan_id: int):
    """Send a friendly repayment reminder notification to the tagged borrower."""
    me = g.current_user
    loan = _get_accessible_loan(loan_id, me.id)
    if loan is None:
        return jsonify({"error": "Loan not found."}), 404
    if loan.lender_id != me.id:
        return jsonify({"error": "Only the lender can send reminders."}), 403
    if loan.borrower_id is None:
        return jsonify({"error": "This friend does not have a linked account yet."}), 400
    if loan.remaining_cents <= 0:
        return jsonify({"error": "This loan is already settled."}), 400

    rem_str = format_money(loan.remaining_cents, loan.currency)
    create_notification(
        user_id=loan.borrower_id,
        kind="payment_reminder",
        title=f"Reminder: {loan.title}",
        message=(
            f"@{me.username} sent a friendly reminder for {rem_str} "
            f"(due {loan.due_date.isoformat()})."
        ),
        loan_id=loan.id,
    )
    db.session.commit()
    return jsonify({"ok": True})


@loans_bp.post("/<int:loan_id>/claim-paid")
@login_required
@require_csrf
@rate_limit("loans_claim", limit=5, window_seconds=300)
def claim_paid(loan_id: int):
    """Allow tagged borrower to notify the lender that they sent a repayment."""
    me = g.current_user
    loan = _get_accessible_loan(loan_id, me.id)
    if loan is None:
        return jsonify({"error": "Loan not found."}), 404
    if loan.borrower_id != me.id:
        return jsonify({"error": "Only the tagged borrower can send a payment notice."}), 403
    if loan.remaining_cents <= 0:
        return jsonify({"error": "This loan is already settled."}), 400

    try:
        data = require_json_object()
        note = validate_short_text(data.get("note") or "", "Note", 0, 160)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    rem_str = format_money(loan.remaining_cents, loan.currency)
    suffix = f" Note: {note}" if note else ""
    create_notification(
        user_id=loan.lender_id,
        kind="payment_claim",
        title=f"Payment sent by @{me.username}",
        message=f"@{me.username} says they repaid toward '{loan.title}' ({rem_str} left).{suffix}",
        loan_id=loan.id,
    )
    db.session.commit()
    return jsonify({"ok": True})
