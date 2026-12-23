from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

FIXTURE = Path(__file__).parent / "fixtures" / "api_scan.xml"
TEST_SECRET = "test-secret-key-for-tests-only-0123456789-0123456789-abcdef"


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    """A known secret for tokens, and empty rate limiters, for every test."""
    from app.config import settings
    from app.security.rate_limit import login_limiter, scan_limiter
    monkeypatch.setattr(settings, "secret_key", TEST_SECRET)
    login_limiter.clear()
    scan_limiter.clear()
    yield
    login_limiter.clear()
    scan_limiter.clear()


@pytest.fixture()
def db_session_factory():
    from app import models  # noqa: F401
    from app.database import Base

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def make_user(factory, username, role, password_hash="not-a-real-hash", is_active=True):
    from app.models import User
    with factory() as db:
        user = User(username=username, password_hash=password_hash, role=role, is_active=is_active)
        db.add(user)
        db.commit()
        return user.id


def bearer(user_id):
    from app.security.tokens import create_access_token
    return {"Authorization": f"Bearer {create_access_token(user_id)}"}


@pytest.fixture()
def admin_headers(db_session_factory):
    return bearer(make_user(db_session_factory, "admin", "admin"))


@pytest.fixture()
def viewer_headers(db_session_factory):
    return bearer(make_user(db_session_factory, "viewer", "viewer"))


@pytest.fixture()
def anon_client(db_session_factory, monkeypatch):
    """A client that is NOT logged in."""
    from fastapi.testclient import TestClient

    from app import main as main_module
    from app.database import get_db
    from app.main import app
    from app.services import scan_service

    def override_get_db():
        db = db_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr(scan_service, "SessionLocal", db_session_factory)
    # main.py's startup code must use the test database too, never your real dev database
    monkeypatch.setattr(main_module, "SessionLocal", db_session_factory)
    monkeypatch.setattr(main_module, "engine", db_session_factory.kw["bind"])
    # No real Nmap in tests: return the saved XML instead
    monkeypatch.setattr(scan_service, "run_scan", lambda *a, **k: FIXTURE.read_text())
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture()
def client(anon_client, admin_headers):
    """Logged in as an admin. Most tests use this one."""
    from fastapi.testclient import TestClient

    from app.main import app
    return TestClient(app, headers=admin_headers)


@pytest.fixture()
def viewer_client(anon_client, viewer_headers):
    from fastapi.testclient import TestClient

    from app.main import app
    return TestClient(app, headers=viewer_headers)