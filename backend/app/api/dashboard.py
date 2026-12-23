from datetime import timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert, Device, Scan, User, utcnow
from app.schemas import DashboardSummary
from app.security.deps import get_current_user

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])

SEVERITIES = ("low", "medium", "high", "critical")


@router.get("/summary", response_model=DashboardSummary)
def summary(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    open_by_sev = {s: 0 for s in SEVERITIES}
    for sev, n in db.execute(select(Alert.severity, func.count()).where(Alert.status == "open")
                             .group_by(Alert.severity)):
        open_by_sev[sev] = open_by_sev.get(sev, 0) + n

    today = utcnow().date()
    days = [today - timedelta(days=i) for i in range(6, -1, -1)]          # last 7 days
    counts = {d: 0 for d in days}
    since = utcnow() - timedelta(days=7)
    for (ts,) in db.execute(select(Alert.first_seen).where(Alert.first_seen >= since)):
        if ts.tzinfo is not None:
            ts = ts.astimezone(timezone.utc)
        if ts.date() in counts:
            counts[ts.date()] += 1

    return {
        "devices_total": db.scalar(select(func.count()).select_from(Device)),
        "scans_total": db.scalar(select(func.count()).select_from(Scan)),
        "open_alerts_total": sum(open_by_sev.values()),
        "open_alerts_by_severity": open_by_sev,
        "alerts_per_day": [{"date": d.isoformat(), "count": counts[d]} for d in days],
        "recent_scans": list(db.scalars(select(Scan).order_by(Scan.id.desc()).limit(5))),
    }