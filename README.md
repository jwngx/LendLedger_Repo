# LendLedger

A modern, security-hardened web application to track money lent to friends—when they took it, when you expect it back, partial/full repayments, `@tag` friend linking, and real-time notifications.

## Features
- **Account System**: Register with a unique `@tag`, display name, email, and strong password; sign in with either `@tag` or email; change password with automatic session invalidation across other devices.
- **Loan Tracking**: Record amount (exact decimal-to-minor-units math), currency (`INR`, `USD`, `EUR`, `GBP`), lent date, expected return date, reason, and notes.
- **Friend Tagging & Notifications**:
  - Tag registered friends by `@username` (with live autocomplete) to instantly notify their account.
  - Also supports offline friends who haven't created an account yet.
  - Automatic daily due-soon (`due today` / `due tomorrow`) and `overdue` notifications, plus manual friendly reminders and borrower "I Paid" payment-claim alerts.
  - Optional browser Desktop Notification support.
- **Repayment Timeline**: Record partial or full repayments with dates and notes; automatic progress bars and collection-health ring.
- **Modern UI**: Glassmorphic fintech design with Midnight Dark & Crisp Light themes.

## Security Controls Implemented
- **Password Hashing**: Memory-hard `scrypt` via `werkzeug.security`.
- **Session Security**: `HttpOnly`, `SameSite=Lax` cookies, session rotation on login/register, and `session_version` revocation on password change.
- **CSRF Protection**: Session-bound synchronizer token checked via `hmac.compare_digest` on all mutating endpoints.
- **XSS & CSP**: Strict Content-Security-Policy (`script-src 'self'; style-src 'self'`) with zero inline JS/CSS and safe DOM `textContent` rendering.
- **BOLA / IDOR Defense**: Object-level lender/borrower authorization checks on every loan, repayment, and notification route.
- **Injection & Mass Assignment Defense**: Parameterized SQLAlchemy 2.0 ORM queries, SQLite `PRAGMA foreign_keys=ON`, escaped `LIKE` wildcards, and strict allowlisted input schemas.
- **Abuse Protection**: Sliding-window rate limiting on auth, search, and reminder endpoints + safe JSON error handlers.

## Running Locally

```powershell
cd C:\Users\jwngs\.gemini\antigravity\scratch\lendledger
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

For production over HTTPS, set:
```powershell
$env:LENDLEDGER_ENV = "production"
$env:LENDLEDGER_SECRET_KEY = "<64-char-random-hex>"
```

## Running Automated Tests

```powershell
python -m unittest discover -s tests -v
```
