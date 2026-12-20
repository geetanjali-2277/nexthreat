from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

FIXTURE = Path(__file__).parent / "fixtures" / "api_scan.xml"


@pytest.fixture()
def db_session_factory():
    from app import models  # noqa: F401
    from app.database import Base

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


@pytest.fixture()
def client(db_session_factory, monkeypatch):
    from fastapi.testclient import TestClient

    from app import database
    from app.database import get_db
    from app.main import app
    from app import main as main_module
    from app.services import scan_service

    def override_get_db():
        db = db_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    test_engine = db_session_factory.kw["bind"]
    monkeypatch.setattr(database, "engine", test_engine)
    monkeypatch.setattr(database, "SessionLocal", db_session_factory)
    monkeypatch.setattr(main_module, "engine", test_engine)
    monkeypatch.setattr(main_module, "SessionLocal", db_session_factory)
    monkeypatch.setattr(scan_service, "SessionLocal", db_session_factory)
    # No real Nmap in tests: return the saved XML instead
    monkeypatch.setattr(scan_service, "run_scan", lambda *a, **k: FIXTURE.read_text())
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()