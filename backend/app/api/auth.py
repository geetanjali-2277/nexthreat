from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import User
from app.schemas import Token, UserOut
from app.security.deps import get_current_user
from app.security.passwords import DUMMY_HASH, verify_password
from app.security.rate_limit import login_limiter
from app.security.tokens import create_access_token
from app.services.audit import write_audit

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/login", response_model=Token)
def login(request: Request, form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    username = form.username.strip().lower()[:64]
    ip = request.client.host if request.client else "unknown"
    key = f"{ip}|{username}"
    login_limiter.check(key)

    user = db.scalar(select(User).where(User.username == username))
    # Always verify a hash, even for an unknown user, so timing does not reveal which usernames exist
    password_ok = verify_password(form.password, user.password_hash if user else DUMMY_HASH)
    if user is None or not password_ok or not user.is_active:
        login_limiter.hit(key)
        write_audit(db, None, "login_failed", details={"username": username, "ip": ip})
        raise HTTPException(401, "Incorrect username or password", headers={"WWW-Authenticate": "Bearer"})

    login_limiter.reset(key)
    write_audit(db, user, "login_success", "user", user.id, {"ip": ip})
    return {"access_token": create_access_token(user.id), "token_type": "bearer",
            "expires_in": settings.access_token_expire_minutes * 60}


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user