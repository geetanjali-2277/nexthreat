from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.detection.engine import run_port_scan_detection
from app.models import Alert, Device, NetworkEvent
from app.schemas import EventIn


def _device_id_for(db: Session, *ips: str | None) -> int | None:
    for ip in ips:
        if ip:
            found = db.scalar(select(Device.id).where(Device.ip_address == ip))
            if found:
                return found
    return None


def store_events(db: Session, events: list[EventIn]) -> tuple[int, int]:
    """Save every event. Each Suricata alert also becomes (or updates) a row in the alerts table."""
    window = timedelta(minutes=settings.alert_dedup_window_minutes)
    alerts_created = 0
    for e in events:
        db.add(NetworkEvent(
            source=e.source, event_type=e.event_type, timestamp=e.timestamp,
            src_ip=e.src_ip, src_port=e.src_port, dst_ip=e.dst_ip, dst_port=e.dst_port,
            protocol=e.protocol, signature=e.signature, severity=e.severity,
            raw_excerpt=e.raw_excerpt))
        if e.event_type != "alert":
            continue
        if e.src_ip and e.src_ip == settings.scanner_ip:
            continue     # your own scanner: stored as an event, never an alert

        title = (e.signature or "Suricata alert")[:160]
        existing = db.scalar(select(Alert).where(
            Alert.alert_type == "suricata", Alert.title == title,
            Alert.src_ip == e.src_ip, Alert.dst_ip == e.dst_ip,
            Alert.status == "open", Alert.last_seen >= e.timestamp - window))
        if existing:
            existing.hit_count += 1          # same alert again: count it, don't add a row
            existing.last_seen = e.timestamp
        else:
            db.add(Alert(
                device_id=_device_id_for(db, e.dst_ip, e.src_ip),
                alert_type="suricata", title=title, severity=e.severity,
                src_ip=e.src_ip, dst_ip=e.dst_ip,
                evidence={"event_excerpt": e.raw_excerpt},
                first_seen=e.timestamp, last_seen=e.timestamp))
            db.flush()   # your session has autoflush off; flush so the next event can find this alert
            alerts_created += 1
    db.flush()    # the detector reads these events back from the database
    alerts_created += run_port_scan_detection(db, events)
    db.commit()
    return len(events), alerts_created