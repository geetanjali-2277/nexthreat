from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import SessionLocal
from app.models import AuthorizedNetwork, Device, Scan, ScanResult
from app.scanners.nmap_scanner import run_scan
from app.scanners.parser import parse_nmap_xml
from app.detection.engine import run_new_device_detection


def get_allowed_cidrs(db: Session) -> list[str]:
    return list(
        db.scalars(
            select(AuthorizedNetwork.cidr).order_by(AuthorizedNetwork.id)
        ).all()
    )


def run_scan_job(scan_id: int) -> None:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            raise ValueError(f"scan {scan_id} does not exist")

        scan.status = "running"
        scan.started_at = datetime.now(timezone.utc)
        db.commit()

        try:
            xml_output = run_scan(
                scan.target,
                scan.profile,
                get_allowed_cidrs(db),
                timeout=settings.scan_timeout_seconds,
            )
            hosts = parse_nmap_xml(xml_output)
            known = [(d.ip_address, d.mac_address) for d in db.scalars(select(Device))]
            now = datetime.now(timezone.utc)
            new_devices = 0

            for host in hosts:
                device = db.scalar(select(Device).where(Device.ip_address == host.ip))
                if device is None:
                    device = Device(
                        ip_address=host.ip,
                        mac_address=host.mac,
                        hostname=host.hostnames[0] if host.hostnames else None,
                        status=host.status,
                        first_seen=now,
                        last_seen=now,
                    )
                    db.add(device)
                    db.flush()
                    new_devices += 1
                else:
                    device.mac_address = host.mac or device.mac_address
                    device.hostname = (
                        host.hostnames[0] if host.hostnames else device.hostname
                    )
                    device.status = host.status
                    device.last_seen = now

                for port in host.ports:
                    db.add(
                        ScanResult(
                            scan_id=scan.id,
                            device_id=device.id,
                            protocol=port.protocol,
                            port=port.port,
                            state=port.state,
                            service_name=port.service,
                            product=port.product,
                            version=port.version,
                        )
                    )

            run_new_device_detection(db, hosts, known)
            scan.hosts_found = len(hosts)
            scan.new_devices = new_devices
            scan.status = "completed"
            scan.error_message = None
            scan.finished_at = now
            db.commit()
        except Exception as exc:
            db.rollback()
            failed_scan = db.get(Scan, scan_id)
            if failed_scan is not None:
                failed_scan.status = "failed"
                failed_scan.error_message = str(exc)
                failed_scan.finished_at = datetime.now(timezone.utc)
                db.commit()
            raise