import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.detection.rules import FlowEvent, HostSeen, detect_new_device, detect_port_scan
from app.detection.severity import compute_severity

T0 = datetime(2026, 12, 20, 9, 0, 0, tzinfo=timezone.utc)
WINDOW, THRESHOLD = 60, 15


def flows(src, dst, ports, start=T0, gap=0.5):
    return [FlowEvent(src, dst, p, start + timedelta(seconds=i * gap)) for i, p in enumerate(ports)]


# ---------- port-scan rule (pure) ----------
def test_many_ports_quickly_is_a_scan():
    found = detect_port_scan(flows("10.0.0.9", "10.0.0.5", range(1, 31)),
                             window_seconds=WINDOW, threshold=THRESHOLD)
    assert len(found) == 1
    assert found[0].distinct_ports == 30
    assert found[0].src_ip == "10.0.0.9" and found[0].dst_ip == "10.0.0.5"


def test_just_below_threshold_is_not_a_scan():
    assert detect_port_scan(flows("a", "b", range(1, 15)), window_seconds=WINDOW, threshold=THRESHOLD) == []


def test_exactly_at_threshold_is_a_scan():
    assert len(detect_port_scan(flows("a", "b", range(1, 16)), window_seconds=WINDOW, threshold=THRESHOLD)) == 1


def test_same_port_again_and_again_is_normal_browsing():
    assert detect_port_scan(flows("a", "b", [443] * 500), window_seconds=WINDOW, threshold=THRESHOLD) == []


def test_slow_scan_spread_over_a_long_time_is_ignored():
    slow = flows("a", "b", range(1, 31), gap=20)        # 30 ports, 20 s apart: only 4 fit in 60 s
    assert detect_port_scan(slow, window_seconds=WINDOW, threshold=THRESHOLD) == []


def test_two_attackers_give_two_findings():
    both = flows("a", "x", range(1, 21)) + flows("b", "x", range(1, 21))
    assert len(detect_port_scan(both, window_seconds=WINDOW, threshold=THRESHOLD)) == 2


def test_same_attacker_two_targets_gives_two_findings():
    both = flows("a", "x", range(1, 21)) + flows("a", "y", range(1, 21))
    assert len(detect_port_scan(both, window_seconds=WINDOW, threshold=THRESHOLD)) == 2


def test_unsorted_input_still_works():
    data = flows("a", "b", range(1, 21))
    data.reverse()
    assert len(detect_port_scan(data, window_seconds=WINDOW, threshold=THRESHOLD)) == 1


# ---------- new-device rule (pure) ----------
KNOWN = [("192.168.1.10", "AA:AA:AA:AA:AA:01"), ("192.168.1.11", None)]


def test_first_scan_builds_inventory_without_alerts():
    assert detect_new_device([HostSeen("192.168.1.50")], []) == []


def test_known_ip_is_not_new():
    assert detect_new_device([HostSeen("192.168.1.10")], KNOWN) == []


def test_unknown_ip_is_new():
    found = detect_new_device([HostSeen("192.168.1.99", "BB:BB:BB:BB:BB:02", "laptop")], KNOWN)
    assert [f.ip for f in found] == ["192.168.1.99"]
    assert found[0].hostname == "laptop"


def test_known_mac_on_a_new_ip_is_not_new():
    assert detect_new_device([HostSeen("192.168.1.77", "aa:aa:aa:aa:aa:01")], KNOWN) == []


# ---------- severity ----------
def test_severity_rises_with_each_input():
    low = compute_severity(ratio=1, confidence=0.5, importance="low")
    mid = compute_severity(ratio=1, confidence=0.7, importance="medium")
    high = compute_severity(ratio=3, confidence=0.9, importance="medium")
    crit = compute_severity(ratio=6, confidence=0.9, importance="high")
    assert [low, mid, high, crit] == ["low", "medium", "high", "critical"]


def test_importance_raises_the_level():
    assert compute_severity(ratio=2, confidence=0.9, importance="low") == "medium"
    assert compute_severity(ratio=2, confidence=0.9, importance="high") == "high"


def test_unknown_importance_counts_as_medium():
    assert compute_severity(ratio=2, confidence=0.7, importance="???") == \
        compute_severity(ratio=2, confidence=0.7, importance="medium")


# ---------- through the API ----------
KEY = "test-sensor-key-123"


@pytest.fixture()
def sensor(monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "sensor_key_hash", hashlib.sha256(KEY.encode()).hexdigest())
    return {"X-Sensor-Key": KEY}


def flow_event(port, second=0, src="192.168.179.128", dst="192.168.179.130"):
    ts = (T0 + timedelta(seconds=second)).isoformat()
    return {"event_type": "flow", "timestamp": ts, "src_ip": src, "src_port": 40000 + port,
            "dst_ip": dst, "dst_port": port, "protocol": "TCP"}


def push(client, events, headers):
    r = client.post("/api/v1/events/ingest", json={"events": events}, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def alerts(client, **params):
    return client.get("/api/v1/alerts", params=params).json()["items"]


def test_a_scan_makes_exactly_one_alert(client, sensor):
    result = push(client, [flow_event(p, p // 4) for p in range(1, 41)], sensor)
    assert result["alerts_created"] == 1
    items = alerts(client)
    assert len(items) == 1
    a = items[0]
    assert a["title"] == "Possible Port Scan"
    assert a["alert_type"] == "port_scan"
    assert a["src_ip"] == "192.168.179.128" and a["dst_ip"] == "192.168.179.130"
    assert a["evidence"]["distinct_ports"] == 40
    assert a["severity"] in ("low", "medium", "high", "critical")


def test_sending_the_same_scan_twice_does_not_duplicate_the_alert(client, sensor):
    batch = [flow_event(p, p // 4) for p in range(1, 41)]
    push(client, batch, sensor)
    assert push(client, batch, sensor)["alerts_created"] == 0
    assert len(alerts(client)) == 1


def test_normal_browsing_makes_no_alert(client, sensor):
    push(client, [flow_event(443, i) for i in range(200)], sensor)
    assert alerts(client) == []


def test_scan_split_over_two_requests_is_still_found(client, sensor):
    first = [flow_event(p, p // 4) for p in range(1, 11)]       # 10 ports: below the threshold
    second = [flow_event(p, p // 4) for p in range(11, 21)]     # 10 more
    assert push(client, first, sensor)["alerts_created"] == 0
    assert push(client, second, sensor)["alerts_created"] == 1
    assert alerts(client)[0]["evidence"]["distinct_ports"] == 20


def test_a_scan_that_grows_updates_the_same_alert(client, sensor):
    push(client, [flow_event(p, p // 4) for p in range(1, 21)], sensor)
    push(client, [flow_event(p, p // 4) for p in range(21, 61)], sensor)
    items = alerts(client)
    assert len(items) == 1
    assert items[0]["evidence"]["distinct_ports"] == 60


def test_your_own_scanner_never_raises_alerts(client, sensor, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "scanner_ip", "192.168.179.128")
    push(client, [flow_event(p, p // 4) for p in range(1, 41)], sensor)
    suricata = {"event_type": "alert", "timestamp": T0.isoformat(), "src_ip": "192.168.179.128",
                "dst_ip": "192.168.179.130", "signature": "ET SCAN Nmap", "severity": "high"}
    push(client, [suricata], sensor)
    assert alerts(client) == []


def test_importance_of_the_network_changes_severity(client, sensor, db_session_factory):
    from app.models import AuthorizedNetwork
    db = db_session_factory()
    db.add(AuthorizedNetwork(cidr="192.168.179.0/24", label="Servers", asset_importance="high"))
    db.commit()
    push(client, [flow_event(p, p // 4) for p in range(1, 61)], sensor)     # 60 ports = ratio 4
    assert alerts(client)[0]["severity"] == "critical"


def test_second_scan_that_finds_a_stranger_raises_new_device_alert(client, monkeypatch):
    from app.services import scan_service
    from tests.conftest import FIXTURE
    client.post("/api/v1/networks", json={"cidr": "192.168.56.0/24"})
    first = client.post("/api/v1/scans", json={"target": "192.168.56.0/24", "profile": "quick"})
    assert first.status_code == 202
    assert alerts(client, alert_type="new_device") == []                     # first scan = baseline

    stranger = FIXTURE.read_text().replace(
        "</nmaprun>",
        '<host><status state="up"/><address addr="192.168.56.200" addrtype="ipv4"/></host></nmaprun>')
    monkeypatch.setattr(scan_service, "run_scan", lambda *a, **k: stranger)
    second = client.post("/api/v1/scans", json={"target": "192.168.56.0/24", "profile": "quick"})
    assert second.status_code == 202
    found = alerts(client, alert_type="new_device")
    assert len(found) == 1
    assert found[0]["src_ip"] == "192.168.56.200"
    assert found[0]["title"] == "New Device Detected"

    third = client.post("/api/v1/scans", json={"target": "192.168.56.0/24", "profile": "quick"})
    assert third.status_code == 202
    assert len(alerts(client, alert_type="new_device")) == 1                 # no longer new


# ---------- your real fixture files (skipped until you have them) ----------
FIXTURES = Path(__file__).parent / "fixtures"


def load_flows(name):
    path = FIXTURES / name
    if not path.exists():
        pytest.skip(f"{name} not created yet")
    out = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event_type") == "flow" and e.get("dest_port") is not None:
            out.append(FlowEvent(e["src_ip"], e["dest_ip"], e["dest_port"],
                                 datetime.fromisoformat(e["timestamp"])))
    return out


def test_real_nmap_pcap_gives_a_port_scan():
    found = detect_port_scan(load_flows("eve_portscan.json"), window_seconds=60, threshold=15)
    assert len(found) >= 1


def test_real_normal_traffic_gives_nothing():
    assert detect_port_scan(load_flows("eve_normal.json"), window_seconds=60, threshold=15) == []