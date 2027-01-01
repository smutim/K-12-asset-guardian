from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from ..auth import require_admin
from ..database import get_db
from ..models import AuditRecord, User
from ..schemas import AuditOut

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=list[AuditOut])
def list_audit_records(
    limit: int = Query(100, ge=1, le=200),
    before_id: int | None = Query(None, gt=0),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    query = db.query(AuditRecord).filter(AuditRecord.school_id == admin.school_id)
    if before_id is not None:
        query = query.filter(AuditRecord.id < before_id)
    return query.order_by(AuditRecord.id.desc()).limit(limit).all()
