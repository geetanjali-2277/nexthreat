from functools import lru_cache
import json
from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    app_name: str = "NexThreat"
    environment: str = "development"
    database_url: str = "sqlite:///./nexthreat_dev.db"

    secret_key: str = "change-me-in-env"
    access_token_expire_minutes: int = 60
    sensor_key_hash: str | None = None

    allowed_origins: list[str] = ["http://localhost:5173"]

    port_scan_window_seconds: int = 60
    port_scan_threshold: int = 15
    alert_dedup_window_minutes: int = 10
    scan_timeout_seconds: int = 300
    admin_username: str = "admin"            # only read by seed.py
    admin_password: str | None = None        # only read by seed.py; delete it from .env afterwards
    scanner_ip: str | None = None   # IP of the machine that runs YOUR scans; its traffic never raises alerts

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def parse_allowed_origins(cls, value: object) -> object:
        if isinstance(value, str):
            stripped = value.strip()
            if stripped.startswith("["):
                return json.loads(stripped)
            return [origin.strip() for origin in stripped.split(",") if origin.strip()]
        return value

    @model_validator(mode="after")
    def validate_secrets_for_env(self) -> "Settings":
        if self.environment.lower() != "development" and (
            self.secret_key == "change-me-in-env" or len(self.secret_key) < 32
        ):
            raise ValueError("SECRET_KEY must be set to a strong value outside development")
        return self

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()