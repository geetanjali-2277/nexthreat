from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import update

from app import models  # noqa: F401  (registers the tables)
from app.api import alerts, auth, dashboard, devices, ingest, network, scan, users
from app.config import settings
from app.database import Base, SessionLocal, engine
from app.models import Scan, utcnow


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(engine)
    # A scan left "running" by a crash would block new scans forever
    with SessionLocal() as db:
        db.execute(update(Scan).where(Scan.status.in_(["queued", "running"])).values(
            status="failed", error_message="Server restarted before the scan finished.",
            finished_at=utcnow()))
        db.commit()
    yield


app = FastAPI(title="NexThreat", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/health")
def health():
    return {"status": "ok"}


app.include_router(auth.router)
app.include_router(users.router)
app.include_router(dashboard.router)
app.include_router(scan.router)
app.include_router(devices.router)
app.include_router(network.router)
app.include_router(alerts.router)
app.include_router(ingest.router)