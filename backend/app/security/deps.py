import hashlib
import hmac

from fastapi import Header, HTTPException

from app.config import settings


def verify_sensor_key(x_sensor_key: str | None = Header(default=None)) -> None:
    """Let a request in only if its X-Sensor-Key matches SENSOR_KEY_HASH from .env."""
    if not settings.sensor_key_hash:
        raise HTTPException(503, "Sensor ingestion is not configured")
    if not x_sensor_key:
        raise HTTPException(401, "Missing sensor key")
    given = hashlib.sha256(x_sensor_key.encode()).hexdigest()
    if not hmac.compare_digest(given, settings.sensor_key_hash.lower()):
        raise HTTPException(401, "Invalid sensor key")


# Dec 24: get_current_user and require_role("admin") go in this file too