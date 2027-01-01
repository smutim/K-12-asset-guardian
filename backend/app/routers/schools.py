from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from ..database import get_db
from ..models import School, User
from ..schemas import SchoolOut
from ..auth import get_current_user

router = APIRouter(prefix="/schools", tags=["schools"])


@router.get("", response_model=list[SchoolOut])
def list_schools(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return db.query(School).filter(School.id == user.school_id).all()
