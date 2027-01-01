from datetime import datetime
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


# -------------------------
# Schools
# -------------------------
class SchoolCreate(BaseModel):
    name: str


class SchoolOut(BaseModel):
    id: int
    name: str
    created_at: datetime

    class Config:
        from_attributes = True


# -------------------------
# Users / Auth
# -------------------------
class UserCreate(BaseModel):
    school_id: int
    email: EmailStr
    password: str = Field(min_length=12, max_length=72)
    is_admin: bool = False

    @field_validator("password")
    @classmethod
    def bcrypt_limit(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password exceeds bcrypt's 72-byte limit")
        return value


class UserOut(BaseModel):
    id: int
    school_id: int
    email: EmailStr
    is_admin: bool
    is_active: bool
    created_at: datetime

    class Config:
        from_attributes = True


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


# -------------------------
# Devices
# -------------------------
class DeviceCreate(BaseModel):
    school_id: int
    asset_tag: str
    serial_number: str
    device_type: str = "Chromebook"
    assigned_to: str = ""


class DeviceOut(BaseModel):
    id: int
    school_id: int
    asset_tag: str | None
    serial_number: str | None
    device_type: str
    assigned_to: str
    status: str | None
    last_seen: datetime | None
    battery_percent: int | None
    created_at: datetime

    class Config:
        from_attributes = True


# -------------------------
# Alerts
# -------------------------
class AlertOut(BaseModel):
    id: int
    school_id: int
    device_id: int | None
    alert_type: str
    severity: str
    message: str | None
    acknowledged: bool
    created_at: datetime

    class Config:
        from_attributes = True


# -------------------------
# Ingest (normalized)
# -------------------------
class IngestDevice(BaseModel):
    asset_tag: str = ""
    serial_number: str = ""
    hostname: str = ""
    ip: str = ""
    mac: str = ""


class IngestUser(BaseModel):
    email: str = ""


class IngestEvent(BaseModel):
    type: str = "web_access"
    url: str | None = None
    domain: str | None = None
    action: str | None = None  # blocked/allowed/observed
    category: str | None = None
    observed_at: str | None = None
    raw: str | None = None
    rule: str | None = None
    timestamp: str | None = None


class WebFilterIngest(BaseModel):
    school_id: int = Field(gt=0)
    source: str = "unknown"
    device: IngestDevice = IngestDevice()
    user: IngestUser = IngestUser()
    event: IngestEvent = IngestEvent()


class DeviceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    asset_tag: str | None = Field(default=None, max_length=100)
    assigned_to: str | None = Field(default=None, max_length=255)
    status: str | None = Field(default=None, max_length=50)


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    school_id: int
    actor_id: int | None
    action: str
    resource_type: str
    resource_id: str | None
    details: dict
    created_at: datetime
