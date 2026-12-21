"""Detection rules. Pure functions: data in, findings out. No database, so they are easy to test."""
from collections import Counter
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class FlowEvent:
    src_ip: str
    dst_ip: str
    dst_port: int
    timestamp: datetime


@dataclass(frozen=True)
class PortScanFinding:
    src_ip: str
    dst_ip: str
    distinct_ports: int
    sample_ports: tuple[int, ...]
    first_seen: datetime
    last_seen: datetime


def detect_port_scan(flows: list[FlowEvent], *, window_seconds: int, threshold: int) -> list[PortScanFinding]:
    """One finding per (source, destination) pair that touched `threshold` or more
    different ports inside any window of `window_seconds`."""
    groups: dict[tuple[str, str], list[FlowEvent]] = {}
    for f in flows:
        groups.setdefault((f.src_ip, f.dst_ip), []).append(f)

    findings = []
    for (src, dst), items in groups.items():
        items.sort(key=lambda f: f.timestamp)
        counts: Counter[int] = Counter()
        left = 0
        best = None                       # (distinct ports, left index, right index)
        for right, flow in enumerate(items):
            counts[flow.dst_port] += 1
            # slide the window: drop flows that are too old
            while (flow.timestamp - items[left].timestamp).total_seconds() > window_seconds:
                old = items[left].dst_port
                counts[old] -= 1
                if counts[old] == 0:
                    del counts[old]
                left += 1
            if best is None or len(counts) > best[0]:
                best = (len(counts), left, right)
        distinct, lo, hi = best
        if distinct >= threshold:
            ports = sorted({f.dst_port for f in items[lo:hi + 1]})
            findings.append(PortScanFinding(src, dst, distinct, tuple(ports[:20]),
                                            items[lo].timestamp, items[hi].timestamp))
    return findings


@dataclass(frozen=True)
class HostSeen:
    ip: str
    mac: str | None = None
    hostname: str | None = None


@dataclass(frozen=True)
class NewDeviceFinding:
    ip: str
    mac: str | None
    hostname: str | None


def detect_new_device(found: list[HostSeen], known: list[tuple[str, str | None]]) -> list[NewDeviceFinding]:
    """A host is new when neither its IP nor its MAC is in the inventory (`known` = (ip, mac) pairs)."""
    if not known:
        return []          # the very first scan builds the inventory, so nothing is "new" yet
    known_ips = {ip for ip, _ in known}
    known_macs = {mac.lower() for _, mac in known if mac}
    result = []
    for h in found:
        if h.ip in known_ips:
            continue
        if h.mac and h.mac.lower() in known_macs:
            continue                       # same machine, different IP
        result.append(NewDeviceFinding(h.ip, h.mac, h.hostname))
    return result