from collections.abc import Generator
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import settings


class Base(DeclarativeBase):
    pass


connect_args = {"check_same_thread": False} if settings.is_sqlite else {}

engine = create_engine(
    settings.database_url,
    connect_args=connect_args,
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)


def init_db() -> None:  
    """Create tables for local dev/seed runs; prefer Alembic for prod migrations."""
    from importlib import import_module

    import_module("app.models")
    Base.metadata.create_all(bind=engine)
    with engine.begin() as connection:
        scan_columns = {column["name"] for column in inspect(connection).get_columns("scans")}
        for column in ("hosts_found", "new_devices"):
            if column not in scan_columns:
                connection.execute(
                    text(f"ALTER TABLE scans ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0")
                )


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


if __name__ == "__main__":
    init_db()