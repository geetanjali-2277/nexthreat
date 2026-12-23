from sqlalchemy.orm import Session

from app.models import AuditLog, User


def write_audit(db: Session, actor: User | None, action: str, target_type: str | None = None,
                target_id: int | str | None = None, details: dict | None = None) -> None:
    """Record who did what. Commits at once, so a failed login is saved even though nothing else is.
    Never put passwords, tokens or keys in `details`."""
    db.add(AuditLog(
        actor_id=actor.id if actor else None,
        actor_type="user" if actor else "anonymous",
        action=action, target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        details=details or {}))
    db.commit()