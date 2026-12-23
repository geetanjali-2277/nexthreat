"""Creates the first admin user. Safe to run twice: it never changes an existing user.

Put ADMIN_USERNAME and ADMIN_PASSWORD in .env, run `python seed.py` from the backend folder,
then delete ADMIN_PASSWORD from .env.
(Demo devices, scans and alerts are added to this file on Dec 29.)
"""
import sys

from sqlalchemy import select

from app.config import settings
from app.database import SessionLocal, init_db
from app.models import User
from app.security.passwords import hash_password


def main() -> None:
    username = settings.admin_username.strip().lower()
    password = settings.admin_password
    if not password or len(password) < 12:
        sys.exit("Set ADMIN_PASSWORD in .env (at least 12 characters), then run this again.")
    init_db()
    with SessionLocal() as db:
        if db.scalar(select(User).where(User.username == username)):
            print(f"User '{username}' already exists. Nothing changed.")
            return
        db.add(User(username=username, password_hash=hash_password(password), role="admin"))
        db.commit()
        print(f"Created admin user '{username}'. Now delete ADMIN_PASSWORD from .env.")


if __name__ == "__main__":
    main()