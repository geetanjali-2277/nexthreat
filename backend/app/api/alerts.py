from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert, User
from app.schemas import AlertOut, AlertPage, AlertUpdate
from app.security.deps import get_current_user, require_role
from app.services.audit import write_audit

# Any logged-in user can read alerts; only an admin can change their status
router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"], dependencies=[Depends(get_current_user)])


@router.get("", response_model=AlertPage)
def list_alerts(
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None,
    status: Literal["open", "acknowledged", "resolved"] | None = None,
    alert_type: Literal["suricata", "port_scan", "new_device"] | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = select(Alert)
    if severity:
        query = query.where(Alert.severity == severity)
    if status:
        query = query.where(Alert.status == status)
    if alert_type:
        query = query.where(Alert.alert_type == alert_type)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    items = db.scalars(query.order_by(Alert.last_seen.desc(), Alert.id.desc())
                       .offset((page - 1) * page_size).limit(page_size))
    return {"items": list(items), "total": total}


@router.get("/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    return alert


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(alert_id: int, body: AlertUpdate, db: Session = Depends(get_db),
                 admin: User = Depends(require_role("admin"))):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    old = alert.status
    alert.status = body.status
    db.commit()
    write_audit(db, admin, "alert_status_changed", "alert", alert.id, {"from": old, "to": body.status})
    return alert