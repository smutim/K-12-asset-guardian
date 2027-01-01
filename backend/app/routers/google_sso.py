"""Workspace login, callback and browser session endpoints."""
from datetime import timedelta, timezone
from html import escape

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import delete, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import google_oidc
from ..audit import record
from ..config import settings
from ..database import get_db
from ..models import BrowserSession, GoogleIdentity, GoogleLoginAttempt, GoogleSchoolConfig, School, User
from ..schemas import UserOut
from ..sso_security import (
    configured, cookie_name, set_cookie, clear_cookie, private_response, random_token,
    digest, utcnow, lookup_session, create_session, csrf_token, verify_csrf,
)

router = APIRouter(prefix="/auth", tags=["Google Workspace SSO"])


def page(title: str, content: str, status_code: int = 200) -> HTMLResponse:
    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} | K-12 Asset Guardian</title>
<style>
:root{{font-family:system-ui,sans-serif;color:#152d44;background:#eef3f7;color-scheme:light}}
*{{box-sizing:border-box}} body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px}}
main{{width:min(100%,440px);padding:36px;border:1px solid #d5e0e8;border-radius:18px;background:white;box-shadow:0 16px 44px #152d4412}}
.brand{{display:flex;gap:12px;align-items:center;font-weight:750;color:#193b54;letter-spacing:-.02em}}
.mark{{background:#194c67;color:white;border-radius:10px;padding:9px;font-weight:800}} h1{{font-size:1.8rem;letter-spacing:-.04em;margin:28px 0 12px}}
p{{color:#455e70;line-height:1.55}} label{{display:block;font-weight:650;margin:22px 0 7px}}
input{{width:100%;font:inherit;padding:12px;border:1px solid #91a9b8;border-radius:8px}}
button,.button{{display:block;width:100%;text-align:center;font:inherit;font-weight:650;border:0;border-radius:8px;padding:13px;margin-top:18px;background:#194c67;color:#fff;text-decoration:none;cursor:pointer}}
button:focus-visible,input:focus-visible,a:focus-visible{{outline:3px solid #008b90;outline-offset:3px}}
a{{color:#185f83}} small{{color:#526e80;font-size:.83rem}} hr{{border:0;border-top:1px solid #e1e9ee;margin:24px 0}}
</style></head><body><main><header class="brand"><span class="mark">AG</span>K-12 Asset Guardian</header>
{content}</main></body></html>"""
    response = HTMLResponse(html, status_code=status_code)
    response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    return private_response(response)


def denied(status_code: int = 403) -> HTMLResponse:
    response = page("Sign-in not completed", """<h1>Sign-in not completed</h1>
<p>Your school or account may not be approved for Workspace sign-in, or the request may have expired. Contact your Asset Guardian administrator if the problem continues.</p>
<a class="button" href="/auth/google/sign-in">Try again</a>""", status_code)
    clear_cookie(response, "attempt")
    return response


def deny_consumed(db: Session, school_id: int, reason: str) -> HTMLResponse:
    # Record only a fixed reason category, not email, tokens, provider errors or subjects.
    db.rollback()
    if db.get(School, school_id):
        record(db, school_id=school_id, actor_id=None, action="auth.google_denied",
               resource_type="school", resource_id=school_id, details={"reason":reason})
        db.commit()
    return denied()


@router.get("/google/sign-in", response_class=HTMLResponse)
def sign_in_page():
    if not configured():
        return page("Sign-in unavailable", "<h1>Sign-in unavailable</h1><p>Google Workspace sign-in is not configured yet. Contact your administrator.</p>", 503)
    return page("Sign in", """<h1>Sign in to your school</h1>
<p>Use your approved school-managed Google Workspace account.</p>
<form method="get" action="/auth/google/start">
<label for="school">School ID</label>
<input id="school" name="school_id" type="number" min="1" required autocomplete="off" inputmode="numeric" placeholder="Enter school ID">
<button type="submit">Continue with Google Workspace</button>
</form><hr><small>Don't know your school ID? Contact your school technology administrator.</small>""")


@router.get("/google/start")
def start(school_id: int = Query(gt=0), db: Session = Depends(get_db)):
    if not configured():
        return denied(503)
    config = db.get(GoogleSchoolConfig, school_id)
    if not config or not config.enabled:
        return denied()
    # Credentials are distinct random values. The browser receives only its binding cookie.
    state, browser, nonce, verifier = (random_token() for _ in range(4))
    now = utcnow()
    db.execute(delete(GoogleLoginAttempt).where(GoogleLoginAttempt.expires_at <= now))
    db.execute(delete(BrowserSession).where(BrowserSession.expires_at <= now))
    db.add(GoogleLoginAttempt(state_digest=digest(state), browser_digest=digest(browser),
                              school_id=school_id, hosted_domain=config.hosted_domain,
                              nonce=nonce, code_verifier=verifier,
                              expires_at=now + timedelta(minutes=settings.google_login_attempt_minutes)))
    db.commit()
    response = RedirectResponse(google_oidc.authorization_url(
        state=state, nonce=nonce, verifier=verifier, hosted_domain=config.hosted_domain), status_code=303)
    set_cookie(response, "attempt", browser, settings.google_login_attempt_minutes * 60)
    return private_response(response)


@router.get("/google/callback")
def callback(request: Request, state: str | None = None, code: str | None = None,
             error: str | None = None, db: Session = Depends(get_db)):
    if not configured():
        return denied(503)
    browser = request.cookies.get(cookie_name("attempt"))
    if not browser or len(browser) != 43 or not state or len(state) != 43:
        return denied()
    state_hash, browser_hash = digest(state), digest(browser)
    now = utcnow()
    attempt = db.query(GoogleLoginAttempt).filter_by(
        state_digest=state_hash, browser_digest=browser_hash).first()
    if not attempt or attempt.expires_at <= now:
        return denied()
    school_id, domain, nonce, verifier = attempt.school_id, attempt.hosted_domain, attempt.nonce, attempt.code_verifier
    # Atomic one-time consumption before any external network call. Concurrent replays lose.
    spent = db.execute(delete(GoogleLoginAttempt).where(
        GoogleLoginAttempt.state_digest == state_hash,
        GoogleLoginAttempt.browser_digest == browser_hash,
        GoogleLoginAttempt.expires_at > now)).rowcount
    db.commit()
    if spent != 1:
        return denied()
    if error is not None or not code or len(code) > 4096:
        return deny_consumed(db, school_id, "cancelled_or_invalid_response")
    try:
        claims = google_oidc.exchange_code(code, verifier)
        email, subject = google_oidc.verified_identity(claims, nonce, domain)
    except google_oidc.GoogleAuthenticationError:
        return deny_consumed(db, school_id, "provider_verification_failed")

    # Recheck configuration on return: a domain may have been disabled during the redirect.
    config = db.get(GoogleSchoolConfig, school_id)
    if not config or not config.enabled or config.hosted_domain != domain:
        return deny_consumed(db, school_id, "school_policy_changed")
    user = db.query(User).filter_by(email=email, school_id=school_id, is_active=True).first()
    approved = db.get(GoogleIdentity, user.id) if user else None
    if (not user or not approved or not approved.enabled or approved.school_id != school_id
            or approved.approved_email != email or approved.approved_domain != domain):
        return deny_consumed(db, school_id, "account_not_approved")
    try:
        if approved.subject is None:
            # Approval was explicit; only the first verified matching Workspace identity can bind.
            # A unique subject and conditional update also prevent concurrent reassignment.
            bound = db.execute(update(GoogleIdentity).where(
                GoogleIdentity.user_id == user.id, GoogleIdentity.school_id == school_id,
                GoogleIdentity.subject.is_(None), GoogleIdentity.enabled.is_(True),
                GoogleIdentity.approved_email == email, GoogleIdentity.approved_domain == domain,
            ).values(subject=subject)).rowcount
            db.refresh(approved)
            if approved.subject != subject:
                return deny_consumed(db, school_id, "subject_binding_conflict")
            if bound == 1:
                record(db, school_id=school_id, actor_id=user.id, action="auth.google_identity_bound",
                       resource_type="user", resource_id=user.id)
        elif approved.subject != subject:
            return deny_consumed(db, school_id, "subject_binding_conflict")

        # Rotate the browser's previous session on every successful login.
        old = request.cookies.get(cookie_name("session"))
        if old and len(old) == 43:
            db.execute(delete(BrowserSession).where(BrowserSession.token_digest == digest(old)))
        raw, session = create_session(db, user, subject, domain)
        record(db, school_id=school_id, actor_id=user.id, action="auth.google_login",
               resource_type="user", resource_id=user.id)
        db.commit()
    except IntegrityError:
        return deny_consumed(db, school_id, "identity_conflict")

    # Google access/ID tokens and application session secrets are never put in URLs.
    response = RedirectResponse("/auth/google/account", status_code=303)
    clear_cookie(response, "attempt")
    set_cookie(response, "session", raw, settings.google_session_minutes * 60)
    return private_response(response)


@router.get("/session")
def session_profile(request: Request, db: Session = Depends(get_db)):
    browser = lookup_session(request, db)
    if not browser:
        return private_response(JSONResponse({"detail": "Not signed in"}, status_code=401))
    user, row, raw = browser
    return private_response(JSONResponse({
        "user": UserOut.model_validate(user).model_dump(mode="json"),
        "expires_at": row.expires_at.replace(tzinfo=timezone.utc).isoformat(),
        "csrf_token": csrf_token(raw),
    }))


@router.get("/google/account", response_class=HTMLResponse)
def account(request: Request, db: Session = Depends(get_db)):
    browser = lookup_session(request, db)
    if not browser:
        return private_response(RedirectResponse("/auth/google/sign-in", status_code=303))
    user, row, raw = browser
    school = db.get(School, user.school_id)
    role = "School administrator" if user.is_admin else "Technology technician"
    return page("Signed in", f"""<h1>You're signed in</h1>
<p><strong>{escape(school.name)}</strong><br>{escape(user.email)}<br>{escape(role)}</p>
<p>Your approved Workspace identity is connected to Asset Guardian.</p>
<form method="post" action="/auth/google/logout"><input type="hidden" name="csrf" value="{csrf_token(raw)}">
<button type="submit">Sign out of Asset Guardian</button></form>""")


@router.post("/google/logout")
def logout(request: Request, csrf: str | None = Form(default=None), db: Session = Depends(get_db)):
    browser = lookup_session(request, db)
    if not browser:
        raise HTTPException(status_code=401, detail="Not signed in")
    user, row, raw = browser
    verify_csrf(request, raw, request.headers.get("x-csrf-token") or csrf)
    db.delete(row)
    record(db, school_id=user.school_id, actor_id=user.id, action="auth.google_logout",
           resource_type="user", resource_id=user.id)
    db.commit()
    response = RedirectResponse("/auth/google/sign-in", status_code=303)
    clear_cookie(response, "session")
    return private_response(response)
