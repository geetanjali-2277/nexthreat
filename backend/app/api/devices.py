from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Device, ScanResult
from app.schemas import DeviceDetail, DeviceOut, DevicePage
from app.security.deps import get_current_user

router = APIRouter(prefix="/api/v1/devices", tags=["devices"], dependencies=[Depends(get_current_user)])


@router.get("", response_model=DevicePage)
def list_devices(
    q: str | None = Query(default=None, max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = select(Device)
    if q:
        like = f"%{q}%"
        query = query.where(or_(Device.ip_address.ilike(like), Device.hostname.ilike(like)))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    items = db.scalars(query.order_by(Device.id).offset((page - 1) * page_size).limit(page_size))
    return {"items": list(items), "total": total}


@router.get("/{device_id}", response_model=DeviceDetail)
def get_device(device_id: int, db: Session = Depends(get_db)):
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(404, "Device not found")
    # Ports from the most recent scan that recorded ports for this device
    latest = db.scalar(
        select(func.max(ScanResult.scan_id)).where(ScanResult.device_id == device_id))
    ports = []
    if latest is not None:
        ports = list(db.scalars(
            select(ScanResult).where(ScanResult.device_id == device_id,
                                     ScanResult.scan_id == latest).order_by(ScanResult.port)))
    data = DeviceOut.model_validate(device).model_dump()
    data["ports"] = ports
    return data