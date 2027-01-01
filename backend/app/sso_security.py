"""Server-side SSO sessions and request integrity checks (no Google token storage)."""
import hashlib
import hmac
import secrets
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, Response
from sqlalchemy.orm import Session

from .config import settings
from .models import BrowserSession, GoogleIdentity, GoogleSchoolConfig, User


def utcnow() -> datetime:
    # SQLAlchemy's current timestamp columns are timezone-naive UTC.
    return datetime.now(timezone.utc).replace(tzinfo=None)


def random_token() -> str:
    return secrets.token_urlsafe(32)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def configured() -> bool:
    return bool(settings.google_oauth_client_id and settings.google_oauth_client_secret
                and settings.google_oauth_redirect_uri)


def secure_cookies() -> bool:
    return bool(settings.google_oauth_redirect_uri and urlsplit(settings.google_oauth_redirect_uri).scheme == "https")


def origin() -> str:
    if not configured():
        raise HTTPException(status_code=503, detail="Google sign-in is not configured")
    uri = urlsplit(settings.google_oauth_redirect_uri)
    return f"{uri.scheme}://{uri.netloc}"


def cookie_name(kind: str) -> str:
    prefix = "__Host-" if secure_cookies() else ""
    return prefix + "guardian-google-" + kind


def set_cookie(response: Response, kind: str, value: str, ttl: int) -> None:
    response.set_cookie(cookie_name(kind), value, max_age=ttl, secure=secure_cookies(),
                        httponly=True, samesite="lax", path="/")


def clear_cookie(response: Response, kind: str) -> None:
    response.delete_cookie(cookie_name(kind), secure=secure_cookies(), httponly=True,
                           samesite="lax", path="/")


def private_response(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def password_allowed(db: Session, school_id: int) -> bool:
    config = db.get(GoogleSchoolConfig, school_id)
    # Disabled SSO is not an implicit password bypass.
    return not config or not config.require_sso


def lookup_session(request: Request, db: Session):
    if not configured():
        return None
    raw = request.cookies.get(cookie_name("session"))
    if not raw or len(raw) != 43:
        return None
    row = db.get(BrowserSession, digest(raw))
    if not row or row.expires_at <= utcnow():
        return None
    user = db.get(User, row.user_id)
    approved = db.get(GoogleIdentity, row.user_id)
    school = db.get(GoogleSchoolConfig, row.school_id)
    if (not user or not user.is_active or user.school_id != row.school_id
            or not approved or not approved.enabled or approved.school_id != row.school_id
            or approved.subject != row.subject or approved.approved_email != user.email.casefold()
            or approved.approved_domain != row.hosted_domain or not school or not school.enabled
            or school.hosted_domain != row.hosted_domain):
        return None
    return user, row, raw


def create_session(db: Session, user: User, subject: str, hosted_domain: str) -> tuple[str, BrowserSession]:
    raw = random_token()
    row = BrowserSession(token_digest=digest(raw), user_id=user.id, school_id=user.school_id,
                         subject=subject, hosted_domain=hosted_domain,
                         expires_at=utcnow() + timedelta(minutes=settings.google_session_minutes))
    db.add(row)
    return raw, row


def csrf_token(raw: str) -> str:
    # Bound to the opaque session, never the Google token. Only delivered same-origin.
    return hmac.new(settings.jwt_secret.get_secret_value().encode(), b"guardian-csrf:" + raw.encode(),
                    hashlib.sha256).hexdigest()


def verify_csrf(request: Request, raw: str, supplied: str | None) -> None:
    if (request.headers.get("origin") != origin() or not supplied or len(supplied) != 64
            or not hmac.compare_digest(supplied.encode("utf-8"), csrf_token(raw).encode("ascii"))):
        raise HTTPException(status_code=403, detail="Invalid browser request integrity token")
