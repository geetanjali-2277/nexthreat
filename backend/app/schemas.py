import ipaddress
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