"""Read Suricata's eve.json and turn each useful line into the event format the API accepts."""
import json
from datetime import datetime, timezone
from pathlib import Path

KEEP = {"alert", "flow"}                      # every other event type is ignored
SEVERITY = {1: "high", 2: "medium", 3: "low"}  # Suricata: 1 is the most serious


def _to_utc(ts: str) -> str:
    return datetime.fromisoformat(ts).astimezone(timezone.utc).isoformat()


def parse_eve_line(line: str) -> dict | None:
    """One eve.json line in, one normalized event out. Returns None for lines we skip."""
    line = line.strip()
    if not line:
        return None
    try:
        raw = json.loads(line)
        if not isinstance(raw, dict) or raw.get("event_type") not in KEEP:
            return None
        event = {
            "source": "suricata",
            "event_type": raw["event_type"],
            "timestamp": _to_utc(raw["timestamp"]),
            "src_ip": raw.get("src_ip"),
            "src_port": raw.get("src_port"),
            "dst_ip": raw.get("dest_ip"),
            "dst_port": raw.get("dest_port"),
            "protocol": raw.get("proto"),
            "signature": None,
            "severity": "info",
            "raw_excerpt": None,
        }
        if raw["event_type"] == "alert":
            alert = raw["alert"]
            event["signature"] = str(alert["signature"])[:255]
            event["severity"] = SEVERITY.get(alert.get("severity"), "info")
            event["raw_excerpt"] = json.dumps({
                k: alert.get(k) for k in ("signature_id", "category", "action")})
        else:
            flow = raw.get("flow", {})
            event["raw_excerpt"] = json.dumps({
                k: flow.get(k) for k in
                ("pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient", "state")})
        return event
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def parse_eve_file(path: str | Path) -> tuple[list[dict], int]:
    """Returns (events, number_of_lines_skipped)."""
    events, skipped = [], 0
    with open(path, encoding="utf-8-sig") as f:
        for line in f:
            if not line.strip():
                continue
            event = parse_eve_line(line)
            if event is None:
                skipped += 1
            else:
                events.append(event)
    return events, skipped