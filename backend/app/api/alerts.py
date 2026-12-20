from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert
from app.schemas import AlertPage

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


# Dec 23: add filters (severity, status, type). Dec 24: add login and roles.
@router.get("", response_model=AlertPage)
def list_alerts(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    total = db.scalar(select(func.count()).select_from(Alert))
    items = db.scalars(select(Alert).order_by(Alert.last_seen.desc(), Alert.id.desc())
                       .offset((page - 1) * page_size).limit(page_size))
    return {"items": list(items), "total": total}