import hashlib
import secrets
from sqlalchemy.orm import Session
from .models import SchoolApiKey


def digest_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def generate_key() -> str:
    return secrets.token_urlsafe(32)


def validate_api_key(db: Session, school_id: int, api_key: str | None) -> bool:
    if not api_key or len(api_key) > 256:
        return False
    return db.query(SchoolApiKey).filter(
        SchoolApiKey.school_id == school_id,
        SchoolApiKey.key == digest_key(api_key),
        SchoolApiKey.is_active.is_(True),
    ).first() is not None
