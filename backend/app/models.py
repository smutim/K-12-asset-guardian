from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


# ----------------------------
# Core Models
# ----------------------------

class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    school_id: Mapped[int] = mapped_column(ForeignKey("schools.id"), nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)


class School(Base):
    __tablename__ = "schools"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    name: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)

    # Optional metadata / identifiers
    district: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    customer_code: Mapped[Optional[str]] = mapped_column(String(100), unique=True, index=True, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    # Relationships
    devices: Mapped[list["Device"]] = relationship(
        "Device",
        back_populates="school",
        cascade="all, delete-orphan",
    )

    api_keys: Mapped[list["SchoolApiKey"]] = relationship(
        "SchoolApiKey",
        back_populates="school",
        cascade="all, delete-orphan",
    )

    events: Mapped[list["Event"]] = relationship(
        "Event",
        back_populates="school",
        cascade="all, delete-orphan",
    )


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    school_id: Mapped[int] = mapped_column(Integer, ForeignKey("schools.id"), nullable=False, index=True)

    # Identifiers
    asset_tag: Mapped[Optional[str]] = mapped_column(String(100), index=True, nullable=True)
    serial_number: Mapped[Optional[str]] = mapped_column(String(128), index=True, nullable=True)
    device_name: Mapped[Optional[str]] = mapped_column(String(255), index=True, nullable=True)

    device_type: Mapped[str] = mapped_column(String(50), default="Chromebook", nullable=False)
    assigned_to: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    battery_percent: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    # State / health
    status: Mapped[Optional[str]] = mapped_column(String(50), index=True, nullable=True)  # e.g. active, lost, retired
    is_online: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    # Relationships
    school: Mapped["School"] = relationship("School", back_populates="devices")

    alerts: Mapped[list["Alert"]] = relationship(
        "Alert",
        back_populates="device",
        cascade="all, delete-orphan",
    )

    network_identities: Mapped[list["DeviceNetworkIdentity"]] = relationship(
        "DeviceNetworkIdentity",
        back_populates="device",
        cascade="all, delete-orphan",
    )

    external_ids: Mapped[list["ExternalDeviceId"]] = relationship(
        "ExternalDeviceId",
        back_populates="device",
        cascade="all, delete-orphan",
    )

    events: Mapped[list["Event"]] = relationship(
        "Event",
        back_populates="device",
        cascade="all, delete-orphan",
    )


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    school_id: Mapped[int] = mapped_column(ForeignKey("schools.id"), nullable=False, index=True)
    device_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("devices.id"), nullable=True, index=True)
    alert_type: Mapped[str] = mapped_column(String(50), nullable=False)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Alert details
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)  # e.g. low/medium/high
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    # Relationships
    device: Mapped["Device"] = relationship("Device", back_populates="alerts")


# ----------------------------
# Extended / Ingestion Models
# (moved here to eliminate duplication issues)
# ----------------------------

class SchoolApiKey(Base):
    __tablename__ = "school_api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    school_id: Mapped[int] = mapped_column(Integer, ForeignKey("schools.id"), nullable=False, index=True)

    # SHA-256 digest of a randomly generated, high-entropy API key. Never store the raw key.
    key: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)

    label: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    school: Mapped["School"] = relationship("School", back_populates="api_keys")


class ExternalDeviceId(Base):
    """
    External system identifier for a device.
    Example: Google Admin deviceId, GoGuardian device id, Jamf id, etc.
    """
    __tablename__ = "external_device_ids"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    device_id: Mapped[int] = mapped_column(Integer, ForeignKey("devices.id"), nullable=False, index=True)

    source: Mapped[str] = mapped_column(String(50), index=True, nullable=False)  # google_chrome, goguardian, jamf
    external_id: Mapped[str] = mapped_column(String(255), index=True, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    device: Mapped["Device"] = relationship("Device", back_populates="external_ids")


class DeviceNetworkIdentity(Base):
    """
    Network identity info for a device (IP/MAC/hostname/source system, etc.)
    """
    __tablename__ = "device_network_identities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    device_id: Mapped[int] = mapped_column(Integer, ForeignKey("devices.id"), nullable=False, index=True)

    source: Mapped[str] = mapped_column(String(50), index=True, nullable=False)  # goguardian, google, jamf
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)  # IPv4/IPv6 max length 45
    mac_address: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    device: Mapped["Device"] = relationship("Device", back_populates="network_identities")


class Event(Base):
    """
    Generic event/telemetry ingestion table.
    Store payload as text to keep DB simple (SQLite/Postgres friendly).
    """
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    school_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("schools.id"), nullable=True, index=True)
    device_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("devices.id"), nullable=True, index=True)

    source: Mapped[str] = mapped_column(String(50), index=True, nullable=False)  # goguardian, google_chrome, manual
    event_type: Mapped[str] = mapped_column(String(100), index=True, nullable=False)

    severity: Mapped[str] = mapped_column(String(20), default="info", nullable=False)
    message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    payload: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    school: Mapped[Optional["School"]] = relationship("School", back_populates="events")
    device: Mapped[Optional["Device"]] = relationship("Device", back_populates="events")


class PolicyRule(Base):
    """
    Policy engine rules to evaluate incoming events.
    Keep this minimal and evolve as your engine matures.
    """
    __tablename__ = "policy_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    school_id: Mapped[int] = mapped_column(ForeignKey("schools.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    rule_type: Mapped[str] = mapped_column(String(50), default="deny_domain", nullable=False)
    params: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Matching logic
    source: Mapped[Optional[str]] = mapped_column(String(50), index=True, nullable=True)
    event_type: Mapped[Optional[str]] = mapped_column(String(100), index=True, nullable=True)

    # Simple rule expression / action (store as text for now)
    condition: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    action: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)


class AuditRecord(Base):
    """Application-level history; no mutation endpoints are exposed."""
    __tablename__ = "audit_records"

    id: Mapped[int] = mapped_column(primary_key=True)
    school_id: Mapped[int] = mapped_column(ForeignKey("schools.id"), nullable=False, index=True)
    actor_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(50), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False, index=True)



class GoogleSchoolConfig(Base):
    """Trusted-operator-managed Workspace domain and password policy per school."""
    __tablename__ = "google_sso_schools"

    school_id: Mapped[int] = mapped_column(ForeignKey("schools.id"), primary_key=True)
    hosted_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    require_sso: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class GoogleIdentity(Base):
    """Explicit approval of a local account; stable Google subject bound once."""
    __tablename__ = "google_sso_identities"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    school_id: Mapped[int] = mapped_column(ForeignKey("schools.id"), nullable=False, index=True)
    approved_email: Mapped[str] = mapped_column(String(255), nullable=False)
    approved_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    subject: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, unique=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class GoogleLoginAttempt(Base):
    """Short-lived, single-use OAuth transaction bound to the initiating browser."""
    __tablename__ = "google_sso_attempts"

    state_digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    browser_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    school_id: Mapped[int] = mapped_column(ForeignKey("schools.id"), nullable=False)
    hosted_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    nonce: Mapped[str] = mapped_column(String(100), nullable=False)
    code_verifier: Mapped[str] = mapped_column(String(100), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)


class BrowserSession(Base):
    """Opaque browser sessions; database holds only the session secret digest."""
    __tablename__ = "google_browser_sessions"

    token_digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    school_id: Mapped[int] = mapped_column(ForeignKey("schools.id"), nullable=False, index=True)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    hosted_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
