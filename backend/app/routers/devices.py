from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Device
from ..schemas import DeviceCreate, DeviceOut, DeviceUpdate
from ..audit import record
from ..auth import get_current_user


router = APIRouter(prefix="/devices", tags=["devices"])


@router.post("", response_model=DeviceOut)
def create_device(
    payload: DeviceCreate,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    # Enforce tenant isolation
    if payload.school_id != user.school_id:
        raise HTTPException(status_code=403, detail="Forbidden")

    device = Device(
        school_id=user.school_id,
        asset_tag=payload.asset_tag,
        serial_number=payload.serial_number,
        device_type=payload.device_type,
        assigned_to=payload.assigned_to,
        status="unknown",
        is_online=False,
    )

    db.add(device)
    db.flush()
    record(db, school_id=user.school_id, actor_id=user.id, action="device.created",
           resource_type="device", resource_id=device.id)
    db.commit()
    db.refresh(device)
    return device


@router.get("", response_model=list[DeviceOut])
def list_devices(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    # Users only see devices in their school
    return (
        db.query(Device)
        .filter(Device.school_id == user.school_id)
        .order_by(Device.asset_tag)
        .all()
    )


@router.get("/{device_id}", response_model=DeviceOut)
def get_device(
    device_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    device = db.get(Device, device_id)
    if not device or device.school_id != user.school_id:
        raise HTTPException(status_code=404, detail="Device not found")

    return device





@router.patch("/{device_id}", response_model=DeviceOut)
def update_device(device_id: int, payload: DeviceUpdate, db: Session = Depends(get_db),
                  user=Depends(get_current_user)):
    device = db.query(Device).filter(Device.id == device_id, Device.school_id == user.school_id).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    changes = payload.model_dump(exclude_unset=True, exclude_none=True)
    if changes:
        before = {field: getattr(device, field) for field in changes if field != "assigned_to"}
        for field, value in changes.items():
            setattr(device, field, value)
        if "status" in changes:
            device.is_online = changes["status"] == "online"
        record(db, school_id=user.school_id, actor_id=user.id, action="device.updated",
               resource_type="device", resource_id=device.id, details={"changed_fields": sorted(changes), "before": before,
                        "after": {field: changes[field] for field in before}})
        db.commit()
        db.refresh(device)
    return device
