"""Trusted operator management of school Workspace policies/approvals."""
import re
import secrets

from pydantic import EmailStr, TypeAdapter
from sqlalchemy import delete
from sqlalchemy.orm import Session

from .audit import record
from .auth import hash_password
from .models import BrowserSession, GoogleIdentity, GoogleLoginAttempt, GoogleSchoolConfig, School, User


def normalized_domain(domain: str) -> str:
    value = domain.strip().casefold()
    if (len(value) > 253 or value in {"gmail.com", "googlemail.com"}
            or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value)):
        raise ValueError("Enter the approved Workspace hosted domain, not a personal email provider")
    return value


def clear_school_sessions(db: Session, school_id: int) -> None:
    db.execute(delete(BrowserSession).where(BrowserSession.school_id == school_id))
    db.execute(delete(GoogleLoginAttempt).where(GoogleLoginAttempt.school_id == school_id))


def configure_school(db: Session, school_id: int, domain: str, *, require_sso: bool = True,
                     enabled: bool = True) -> GoogleSchoolConfig:
    if not db.get(School, school_id):
        raise ValueError("Unknown school")
    domain = normalized_domain(domain)
    config = db.get(GoogleSchoolConfig, school_id)
    if not config:
        config = GoogleSchoolConfig(school_id=school_id, hosted_domain=domain)
        db.add(config)
    elif config.hosted_domain != domain:
        # Domain changes must not silently carry old approvals into the new trust boundary.
        if db.query(GoogleIdentity).filter_by(school_id=school_id).first():
            raise ValueError("Existing approvals require a reviewed domain migration")
        config.hosted_domain = domain
    config.require_sso, config.enabled = require_sso, enabled
    clear_school_sessions(db, school_id)
    record(db, school_id=school_id, actor_id=None, action="operator.google_sso_configured",
           resource_type="school", resource_id=school_id,
           details={"domain":domain, "enabled":enabled, "require_sso":require_sso})
    return config


def approve_user(db: Session, school_id: int, email: str, *, subject: str | None = None,
                 admin: bool = False) -> User:
    config = db.get(GoogleSchoolConfig, school_id)
    if not config or not config.enabled:
        raise ValueError("Configure this school's Workspace policy first")
    email = str(TypeAdapter(EmailStr).validate_python(email)).casefold()
    if subject is not None and (not subject or len(subject) > 255 or subject != subject.strip()):
        raise ValueError("Invalid Google OIDC subject")
    user = db.query(User).filter_by(email=email).first()
    if user is not None and (user.school_id != school_id or not user.is_active or (admin and not user.is_admin)):
        raise ValueError("Account is not approved for this school and role")
    if user is None:
        # User never learns this random password; access is through the approved Workspace identity.
        user = User(school_id=school_id, email=email, is_admin=admin,
                    hashed_password=hash_password(secrets.token_urlsafe(32)))
        db.add(user)
        db.flush()
        record(db, school_id=school_id, actor_id=None, action="operator.google_user_provisioned",
               resource_type="user", resource_id=user.id)
    approval = db.get(GoogleIdentity, user.id)
    if approval is None:
        approval = GoogleIdentity(user_id=user.id, school_id=school_id,
                                  approved_email=email, approved_domain=config.hosted_domain,
                                  subject=subject, enabled=True)
        db.add(approval)
    else:
        if (approval.school_id != school_id or approval.approved_email != email
                or approval.approved_domain != config.hosted_domain
                or (subject is not None and approval.subject not in {None, subject})):
            raise ValueError("Existing approval cannot be reassigned automatically")
        if approval.subject is None and subject is not None:
            approval.subject = subject
        approval.enabled = True
    db.execute(delete(BrowserSession).where(BrowserSession.user_id == user.id))
    record(db, school_id=school_id, actor_id=None, action="operator.google_identity_approved",
           resource_type="user", resource_id=user.id, details={"prebound":approval.subject is not None})
    return user


def revoke_user(db: Session, school_id: int, user_id: int) -> None:
    approval = db.query(GoogleIdentity).filter_by(school_id=school_id, user_id=user_id).first()
    if approval is None:
        raise ValueError("No approval for this user in the school")
    approval.enabled = False
    db.execute(delete(BrowserSession).where(BrowserSession.user_id == user_id,
                                           BrowserSession.school_id == school_id))
    record(db, school_id=school_id, actor_id=None, action="operator.google_identity_revoked",
           resource_type="user", resource_id=user_id)
