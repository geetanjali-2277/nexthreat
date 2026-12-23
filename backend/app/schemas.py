from datetime import datetime, timezone
from typing import Literal
import ipaddress
import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.scanners.nmap_scanner import PROFILES


class ScanCreate(BaseModel):
    target: str = Field(min_length=1, max_length=64)
    profile: str = "quick"

    @field_validator("target")
    @classmethod
    def strip_target(cls, v: str) -> str:
        target = v.strip()
        if not target:
            raise ValueError("target must not be blank")
        return target

    @field_validator("profile")
    @classmethod
    def known_profile(cls, v: str) -> str:
        if v not in PROFILES:
            raise ValueError(f"profile must be one of: {', '.join(PROFILES)}")
        return v


class NetworkCreate(BaseModel):
    cidr: str = Field(min_length=1, max_length=43)
    label: str = Field(default="Lab network", min_length=1, max_length=120)

    @field_validator("cidr")
    @classmethod
    def safe_network(cls, v: str) -> str:
        try:
            net = ipaddress.ip_network(v.strip(), strict=False)
        except ValueError:
            raise ValueError("not a valid network, e.g. 192.168.56.0/24")
        if net.version != 4:
            raise ValueError("only IPv4 networks are supported")
        if not net.is_private or net.is_loopback or net.is_link_local or net.is_multicast:
            raise ValueError("only private lab networks can be authorized")
        if net.prefixlen < 16:
            raise ValueError("network too large, use /16 or smaller")
        return str(net)


class OutBase(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class NetworkOut(OutBase):
    id: int
    cidr: str
    label: str
    asset_importance: str
    created_at: datetime


class PortOut(OutBase):
    port: int
    protocol: str
    state: str
    service_name: str | None
    product: str | None
    version: str | None


class ScanResultOut(PortOut):
    ip_address: str


class ScanOut(OutBase):
    id: int
    target: str
    profile: str
    status: str
    error_message: str | None
    hosts_found: int
    new_devices: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ScanDetail(ScanOut):
    results: list[ScanResultOut]


class ScanPage(BaseModel):
    items: list[ScanOut]
    total: int


class DeviceOut(OutBase):
    id: int
    ip_address: str
    mac_address: str | None
    hostname: str | None
    status: str
    first_seen: datetime
    last_seen: datetime


class DeviceDetail(DeviceOut):
    ports: list[PortOut]


class DevicePage(BaseModel):
    items: list[DeviceOut]
    total: int


class EventIn(BaseModel):
    source: str = Field(default="suricata", max_length=32)
    event_type: Literal["alert", "flow"]
    timestamp: datetime
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    signature: str | None = Field(default=None, max_length=255)
    severity: Literal["info", "low", "medium", "high"] = "info"
    raw_excerpt: str | None = Field(default=None, max_length=2000)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def valid_ip(cls, v: str | None) -> str | None:
        if v is None:
            return v
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            raise ValueError("not a valid IP address")

    @field_validator("timestamp")
    @classmethod
    def to_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc)


class EventBatch(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=1000)


class IngestResult(BaseModel):
    stored: int
    alerts_created: int


class AlertOut(OutBase):
    id: int
    device_id: int | None
    alert_type: str
    title: str
    severity: str
    status: str
    src_ip: str | None
    dst_ip: str | None
    evidence: dict
    hit_count: int
    first_seen: datetime
    last_seen: datetime


class AlertPage(BaseModel):
    items: list[AlertOut]
    total: int

class AlertUpdate(BaseModel):
    status: Literal["open", "acknowledged", "resolved"]

# ---------- Dec 24: users, login, dashboard ----------
class UserCreate(BaseModel):
    username: str
    password: str = Field(min_length=12, max_length=128)
    role: Literal["admin", "viewer"] = "viewer"

    @field_validator("username")
    @classmethod
    def clean_username(cls, v: str) -> str:
        v = v.strip().lower()
        if not re.fullmatch(r"[a-z0-9_.-]{3,64}", v):
            raise ValueError("username must be 3 to 64 characters: letters, digits, dot, dash, underscore")
        return v


class UserUpdate(BaseModel):
    role: Literal["admin", "viewer"] | None = None
    is_active: bool | None = None


class UserOut(OutBase):
    id: int
    username: str
    role: str
    is_active: bool
    created_at: datetime


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int          # seconds


class DayCount(BaseModel):
    date: str
    count: int


class DashboardSummary(BaseModel):
    devices_total: int
    scans_total: int
    open_alerts_total: int
    open_alerts_by_severity: dict[str, int]
    alerts_per_day: list[DayCount]
    recent_scans: list[ScanOut]