import json
from fastapi import APIRouter, Depends, HTTPException, Security
from fastapi.security import APIKeyHeader
from sqlalchemy.orm import Session
from ..database import get_db
from ..models import Device, DeviceNetworkIdentity, Event
from ..schemas import WebFilterIngest
from ..api_keys import validate_api_key
from ..policy_engine import evaluate_event

router = APIRouter(prefix="/ingest", tags=["ingest"])
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def correlate_device(db: Session, payload: WebFilterIngest):
    # Every lookup, including fallback IP/MAC lookups, is tenant-scoped.
    devices = db.query(Device).filter(Device.school_id == payload.school_id)
    dev = payload.device
    for field, value in [(Device.serial_number, dev.serial_number), (Device.asset_tag, dev.asset_tag)]:
        if value.strip():
            found = devices.filter(field == value.strip()).all()
            if found:
                return found[0] if len(found) == 1 else None
    identities = devices.join(DeviceNetworkIdentity, DeviceNetworkIdentity.device_id == Device.id)
    for field, value in [(DeviceNetworkIdentity.mac_address, dev.mac), (DeviceNetworkIdentity.ip_address, dev.ip)]:
        if value.strip():
            found = identities.filter(field == value.strip()).all()
            if found:
                return found[0] if len(found) == 1 else None
    return None


async def accept_event(payload: WebFilterIngest, db: Session, api_key: str | None, source: str):
    if not validate_api_key(db, payload.school_id, api_key):
        raise HTTPException(status_code=401, detail="Invalid API key")
    device = correlate_device(db, payload)
    ev = payload.event
    action = (ev.action or "").strip().lower()
    event_type = ev.type.strip()
    db.add(Event(
        school_id=payload.school_id, device_id=device.id if device else None,
        source=source, event_type=event_type,
        severity="medium" if action == "blocked" else "info",
        message=f"{event_type} {action}: {ev.domain or ev.url or ''}",
        payload=json.dumps({"device": payload.device.model_dump(), "user": payload.user.model_dump(),
                            "event": ev.model_dump(), "source": source}),
    ))
    db.commit()
    if device:
        await evaluate_event(db=db, school_id=payload.school_id, device=device,
                             event_type=event_type, payload=ev.model_dump())
    return {"ok": True}


@router.post("/webfilter")
async def ingest_webfilter(payload: WebFilterIngest, db: Session = Depends(get_db),
                           api_key: str | None = Security(api_key_header)):
    return await accept_event(payload, db, api_key, payload.source)
