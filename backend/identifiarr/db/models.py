from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ApiToken(Base):
    __tablename__ = "api_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    token_hash: Mapped[str] = mapped_column(String(128), unique=True)
    prefix: Mapped[str] = mapped_column(String(12))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict | list | str | int | float | bool | None] = mapped_column(JSON)


class Network(Base):
    """A subnet / VLAN Identifiarr watches."""

    __tablename__ = "networks"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    cidr: Mapped[str] = mapped_column(String(64), unique=True)
    vlan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    interface: Mapped[str | None] = mapped_column(String(32), nullable=True)  # L2 attached iface
    gateway: Mapped[str | None] = mapped_column(String(64), nullable=True)
    color: Mapped[str] = mapped_column(String(16), default="#6366f1")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    auto_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    sweep_interval: Mapped[int] = mapped_column(Integer, default=300)  # seconds
    deep_scan: Mapped[bool] = mapped_column(Boolean, default=True)
    last_sweep: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class SnmpTarget(Base):
    """A switch/router queried over SNMP for ARP, FDB and LLDP tables."""

    __tablename__ = "snmp_targets"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    host: Mapped[str] = mapped_column(String(128), unique=True)
    port: Mapped[int] = mapped_column(Integer, default=161)
    version: Mapped[str] = mapped_column(String(4), default="2c")  # 1, 2c, 3
    community_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    v3_user: Mapped[str | None] = mapped_column(String(64), nullable=True)
    v3_auth_proto: Mapped[str | None] = mapped_column(String(16), nullable=True)
    v3_auth_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    v3_priv_proto: Mapped[str | None] = mapped_column(String(16), nullable=True)
    v3_priv_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    role: Mapped[str] = mapped_column(String(16), default="switch")  # switch | router | ap
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_poll: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_status: Mapped[str | None] = mapped_column(Text, nullable=True)
    snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    sys_descr: Mapped[str | None] = mapped_column(Text, nullable=True)
    sys_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    # Primary identity. Nullable for devices only seen across a router (no MAC yet).
    mac: Mapped[str | None] = mapped_column(String(17), unique=True, nullable=True, index=True)
    ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    network_id: Mapped[int | None] = mapped_column(ForeignKey("networks.id", ondelete="SET NULL"), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Fingerprint results (auto)
    vendor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    os: Mapped[str | None] = mapped_column(String(128), nullable=True)
    device_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    evidence: Mapped[list | None] = mapped_column(JSON, default=list)

    # User overrides (win over auto values)
    name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    user_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    user_vendor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    user_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[list | None] = mapped_column(JSON, default=list)
    trusted: Mapped[bool] = mapped_column(Boolean, default=False)
    ha_tracking: Mapped[bool] = mapped_column(Boolean, default=False)
    notify: Mapped[bool] = mapped_column(Boolean, default=False)  # online/offline alerts

    random_mac: Mapped[bool] = mapped_column(Boolean, default=False)
    is_infrastructure: Mapped[bool] = mapped_column(Boolean, default=False)
    online: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_port_scan: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_deep_scan: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)

    # Topology placement (manual drag positions)
    pos_x: Mapped[float | None] = mapped_column(Float, nullable=True)
    pos_y: Mapped[float | None] = mapped_column(Float, nullable=True)

    services: Mapped[list["Service"]] = relationship(back_populates="device", cascade="all, delete-orphan", passive_deletes=True)
    observations: Mapped[list["Observation"]] = relationship(back_populates="device", cascade="all, delete-orphan", passive_deletes=True)
    addresses: Mapped[list["Address"]] = relationship(back_populates="device", cascade="all, delete-orphan", passive_deletes=True)


class Address(Base):
    """Every IP/hostname a device has had: history."""

    __tablename__ = "addresses"
    __table_args__ = (UniqueConstraint("device_id", "kind", "value"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16))  # ip | hostname | mac
    value: Mapped[str] = mapped_column(String(255))
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    device: Mapped[Device] = relationship(back_populates="addresses")


class Observation(Base):
    """A raw piece of fingerprint evidence from one source (latest value per source+key)."""

    __tablename__ = "observations"
    __table_args__ = (UniqueConstraint("device_id", "source", "key"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(32))  # oui, dhcp, mdns, ssdp, nmap, snmp, netbios, dns, lldp
    key: Mapped[str] = mapped_column(String(64))
    value: Mapped[dict | list | str | None] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    device: Mapped[Device] = relationship(back_populates="observations")


class Service(Base):
    __tablename__ = "services"
    __table_args__ = (UniqueConstraint("device_id", "port", "protocol"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(8), default="tcp")
    name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    product: Mapped[str | None] = mapped_column(String(128), nullable=True)
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cpe: Mapped[list | None] = mapped_column(JSON, default=list)
    risk: Mapped[str | None] = mapped_column(String(16), nullable=True)  # info/low/medium/high/critical
    risk_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    cves: Mapped[list | None] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    device: Mapped[Device] = relationship(back_populates="services")


class Link(Base):
    """A topology edge. Endpoints are devices; port names are optional."""

    __tablename__ = "links"
    __table_args__ = (UniqueConstraint("src_device_id", "dst_device_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    src_device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    dst_device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    src_port: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_port: Mapped[str | None] = mapped_column(String(64), nullable=True)
    speed_mbps: Mapped[int | None] = mapped_column(Integer, nullable=True)
    vlans: Mapped[list | None] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(16), default="fdb")  # lldp | cdp | fdb | manual | gateway
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(32))  # new_device, online, offline, ip_change, new_port, port_closed, new_cve, scan
    severity: Mapped[str] = mapped_column(String(16), default="info")
    message: Mapped[str] = mapped_column(Text)
    data: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class PresenceSample(Base):
    """Compact online/offline transitions used to draw uptime bars."""

    __tablename__ = "presence"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    online: Mapped[bool] = mapped_column(Boolean)


class StatSample(Base):
    """Periodic network-wide counters for dashboard charts."""

    __tablename__ = "stats"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    total: Mapped[int] = mapped_column(Integer)
    online: Mapped[int] = mapped_column(Integer)


class AlertRule(Base):
    __tablename__ = "alert_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    event_kinds: Mapped[list] = mapped_column(JSON, default=list)
    min_severity: Mapped[str] = mapped_column(String(16), default="info")
    only_trusted: Mapped[bool] = mapped_column(Boolean, default=False)  # e.g. offline alerts only for trusted devices
    only_untrusted: Mapped[bool] = mapped_column(Boolean, default=False)
    only_watched: Mapped[bool] = mapped_column(Boolean, default=False)  # devices with notify on
    network_ids: Mapped[list | None] = mapped_column(JSON, default=list)  # empty = all
    channels: Mapped[list] = mapped_column(JSON, default=list)  # ["pushbullet", "webhook"]
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    cooldown_s: Mapped[int] = mapped_column(Integer, default=0)


class LearnedRule(Base):
    """A signature captured when the user labels a device; used to identify look-alikes."""

    __tablename__ = "learned_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), unique=True)
    label: Mapped[str] = mapped_column(String(128))
    features: Mapped[dict] = mapped_column(JSON, default=dict)
    values: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class CveCache(Base):
    __tablename__ = "cve_cache"
    cpe: Mapped[str] = mapped_column(String(255), primary_key=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    cves: Mapped[list] = mapped_column(JSON, default=list)
