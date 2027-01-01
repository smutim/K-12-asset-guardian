from fastapi import APIRouter, Depends, Security
from sqlalchemy.orm import Session
from ..database import get_db
from ..schemas import WebFilterIngest
from .ingest import accept_event, api_key_header

router = APIRouter(prefix="/ingest", tags=["ingest"])


@router.post("/goguardian")
async def ingest_goguardian(payload: WebFilterIngest, db: Session = Depends(get_db),
                           api_key: str | None = Security(api_key_header)):
    return await accept_event(payload, db, api_key, "goguardian")
