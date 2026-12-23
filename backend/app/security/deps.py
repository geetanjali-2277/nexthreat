import hashlib
import hmac

from fastapi import Depends, Header, HTTPException
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import User
from app.security.tokens import decode_token

# tokenUrl makes the Authorize button in /docs work
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> User:
    """Reads the user from the database on every request, so a changed role or a
    deactivated account takes effect immediately, not when the token expires."""
    unauthorized = HTTPException(401, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"})
    user_id = decode_token(token)
    if user_id is None:
        raise unauthorized
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise unauthorized
    return user


def require_role(*roles: str):
    def checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(403, "You do not have permission to do this")
        return user
    return checker


def verify_sensor_key(x_sensor_key: str | None = Header(default=None)) -> None:
    """Let a request in only if its X-Sensor-Key matches SENSOR_KEY_HASH from .env."""
    if not settings.sensor_key_hash:
        raise HTTPException(503, "Sensor ingestion is not configured")
    if not x_sensor_key:
        raise HTTPException(401, "Missing sensor key")
    given = hashlib.sha256(x_sensor_key.encode()).hexdigest()
    if not hmac.compare_digest(given, settings.sensor_key_hash.lower()):
        raise HTTPException(401, "Invalid sensor key")