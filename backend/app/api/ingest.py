from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas import EventBatch, IngestResult
from app.security.deps import verify_sensor_key
from app.services.event_service import store_events

router = APIRouter(prefix="/api/v1/events", tags=["ingest"])


@router.post("/ingest", response_model=IngestResult, dependencies=[Depends(verify_sensor_key)])
def ingest_events(batch: EventBatch, db: Session = Depends(get_db)):
    stored, alerts_created = store_events(db, batch.events)
    return {"stored": stored, "alerts_created": alerts_created}