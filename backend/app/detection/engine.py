"""Loads events, runs the rules, saves alerts. Skips your own scanner and merges duplicates."""
import ipaddress
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.detection.rules import FlowEvent, HostSeen, detect_new_device, detect_port_scan
from app.detection.severity import compute_severity
from app.models import Alert, AuthorizedNetwork, Device, NetworkEvent, utcnow


def _importance_for(db: Session, ip: str | None) -> str:
    if not ip:
        return "medium"
    device = db.scalar(select(Device).where(Device.ip_address == ip))
    if device and device.importance != "medium":
        return device.importance
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "medium"
    for net in db.scalars(select(AuthorizedNetwork)):
        if addr in ipaddress.ip_network(net.cidr, strict=False):
            return net.asset_importance
    return "medium"


def _device_id(db: Session, ip: str | None) -> int | None:
    return db.scalar(select(Device.id).where(Device.ip_address == ip)) if ip else None


def _save_alert(db: Session, *, alert_type: str, title: str, severity: str, src_ip: str | None,
                dst_ip: str | None, evidence: dict, first_seen: datetime, last_seen: datetime) -> bool:
    """Create the alert, or merge into an open one for the same thing. True if a new row was made."""
    window = timedelta(minutes=settings.alert_dedup_window_minutes)
    existing = db.scalar(select(Alert).where(
        Alert.alert_type == alert_type, Alert.title == title,
        Alert.src_ip == src_ip, Alert.dst_ip == dst_ip,
        Alert.status == "open", Alert.last_seen >= first_seen - window))
    if existing:
        # Seeing the same scan again changes nothing, unless it now covers more ports
        if evidence.get("distinct_ports", 0) > (existing.evidence or {}).get("distinct_ports", 0):
            existing.evidence = evidence
            existing.severity = severity
            existing.last_seen = last_seen
        return False
    db.add(Alert(alert_type=alert_type, title=title, severity=severity, src_ip=src_ip, dst_ip=dst_ip,
                 device_id=_device_id(db, dst_ip or src_ip), evidence=evidence,
                 first_seen=first_seen, last_seen=last_seen))
    db.flush()    # autoflush is off in your session, so flush to let the next lookup see this alert
    return True


def run_port_scan_detection(db: Session, events: list) -> int:
    """Call after the batch's events are flushed. Returns the number of NEW alerts."""
    flows = [e for e in events
             if e.event_type == "flow" and e.src_ip and e.dst_ip and e.dst_port is not None]
    sources = {e.src_ip for e in flows} - {settings.scanner_ip}
    if not sources:
        return 0
    since = min(e.timestamp for e in flows) - timedelta(seconds=settings.port_scan_window_seconds)
    # Read from the database, not just this batch, so a scan split over two batches is still seen
    rows = db.scalars(select(NetworkEvent).where(
        NetworkEvent.event_type == "flow", NetworkEvent.src_ip.in_(sources),
        NetworkEvent.dst_ip.is_not(None), NetworkEvent.dst_port.is_not(None),
        NetworkEvent.timestamp >= since))
    findings = detect_port_scan(
        [FlowEvent(r.src_ip, r.dst_ip, r.dst_port, r.timestamp) for r in rows],
        window_seconds=settings.port_scan_window_seconds, threshold=settings.port_scan_threshold)

    created = 0
    for f in findings:
        ratio = f.distinct_ports / settings.port_scan_threshold
        severity = compute_severity(ratio=ratio, confidence=0.9 if ratio >= 3 else 0.7,
                                    importance=_importance_for(db, f.dst_ip))
        created += _save_alert(
            db, alert_type="port_scan", title="Possible Port Scan", severity=severity,
            src_ip=f.src_ip, dst_ip=f.dst_ip, first_seen=f.first_seen, last_seen=f.last_seen,
            evidence={"distinct_ports": f.distinct_ports, "threshold": settings.port_scan_threshold,
                      "window_seconds": settings.port_scan_window_seconds,
                      "sample_ports": list(f.sample_ports),
                      "first_seen": f.first_seen.isoformat(), "last_seen": f.last_seen.isoformat()})
    return created


def run_new_device_detection(db: Session, hosts: list, known: list[tuple[str, str | None]]) -> int:
    """`known` is the inventory as it was BEFORE the scan. Returns the number of NEW alerts."""
    seen = [HostSeen(ip=h.ip, mac=h.mac, hostname=h.hostnames[0] if h.hostnames else None)
            for h in hosts if h.status == "up"]
    created = 0
    for f in detect_new_device(seen, known):
        now = utcnow()
        severity = compute_severity(ratio=1.0, confidence=0.8, importance=_importance_for(db, f.ip))
        created += _save_alert(
            db, alert_type="new_device", title="New Device Detected", severity=severity,
            src_ip=f.ip, dst_ip=None, first_seen=now, last_seen=now,
            evidence={"ip": f.ip, "mac": f.mac, "hostname": f.hostname})
    return created