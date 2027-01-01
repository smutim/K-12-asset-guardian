from sqlalchemy.orm import Session
from .models import AuditRecord


def record(db: Session, *, school_id: int, actor_id: int | None, action: str,
           resource_type: str, resource_id: str | int | None = None, details: dict | None = None):
    # The caller commits the audit row in the same transaction as the change.
    # Only callers' explicitly selected non-secret metadata belongs in details.
    db.add(AuditRecord(
        school_id=school_id, actor_id=actor_id, action=action, resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        details=details or {},
    ))
