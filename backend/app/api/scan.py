from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.models import Scan, ScanResult, User
from app.scanners.validators import validate_target
from app.schemas import ScanCreate, ScanDetail, ScanOut, ScanPage
from app.security.deps import get_current_user, require_role
from app.security.rate_limit import scan_limiter
from app.services.audit import write_audit
from app.services.scan_service import get_allowed_cidrs, run_scan_job

# Any logged-in user can read scans; only an admin can start one
router = APIRouter(prefix="/api/v1/scans", tags=["scans"], dependencies=[Depends(get_current_user)])


@router.post("", response_model=ScanOut, status_code=202)
def start_scan(body: ScanCreate, background_tasks: BackgroundTasks, db: Session = Depends(get_db),
               admin: User = Depends(require_role("admin"))):
    scan_limiter.check(f"user:{admin.id}")
    try:
        target = validate_target(body.target, get_allowed_cidrs(db))
    except ValueError as e:
        raise HTTPException(400, str(e))
    busy = db.scalar(select(Scan.id).where(Scan.status.in_(["queued", "running"])).limit(1))
    if busy is not None:
        raise HTTPException(409, "Another scan is already running. Try again when it finishes.")
    scan_limiter.hit(f"user:{admin.id}")
    scan = Scan(target=target, profile=body.profile, status="queued", initiated_by_id=admin.id)
    db.add(scan)
    db.commit()
    write_audit(db, admin, "scan_started", "scan", scan.id, {"target": target, "profile": body.profile})
    background_tasks.add_task(run_scan_job, scan.id)
    return scan


@router.get("", response_model=ScanPage)
def list_scans(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    total = db.scalar(select(func.count()).select_from(Scan))
    items = db.scalars(select(Scan).order_by(Scan.id.desc())
                       .offset((page - 1) * page_size).limit(page_size))
    return {"items": list(items), "total": total}


@router.get("/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.scalar(select(Scan).where(Scan.id == scan_id)
                     .options(selectinload(Scan.results).selectinload(ScanResult.device)))
    if scan is None:
        raise HTTPException(404, "Scan not found")
    return scan