import hashlib

import pytest

KEY = "test-sensor-key-123"


@pytest.fixture()
def sensor(monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "sensor_key_hash", hashlib.sha256(KEY.encode()).hexdigest())
    return {"X-Sensor-Key": KEY}


def flow(**over):
    e = {"event_type": "flow", "timestamp": "2026-12-20T09:20:27+00:00",
         "src_ip": "192.168.179.128", "src_port": 4000,
         "dst_ip": "192.168.179.130", "dst_port": 22, "protocol": "TCP"}
    e.update(over)
    return e


def alert(**over):
    e = flow(event_type="alert", signature="ET SCAN Nmap Scan", severity="high",
             timestamp="2026-12-20T09:21:00+00:00")
    e.update(over)
    return e


def post(client, events, headers):
    return client.post("/api/v1/events/ingest", json={"events": events}, headers=headers)


def test_missing_key_is_401(client, sensor):
    assert post(client, [flow()], {}).status_code == 401


def test_wrong_key_is_401(client, sensor):
    assert post(client, [flow()], {"X-Sensor-Key": "wrong"}).status_code == 401


def test_key_is_checked_before_the_body(client, sensor):
    r = client.post("/api/v1/events/ingest", json={"events": "junk"})
    assert r.status_code == 401


def test_not_configured_refuses_everything(client, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "sensor_key_hash", None)
    assert post(client, [flow()], {"X-Sensor-Key": KEY}).status_code == 503


def test_flow_is_stored_but_makes_no_alert(client, sensor):
    r = post(client, [flow()], sensor)
    assert r.status_code == 200
    assert r.json() == {"stored": 1, "alerts_created": 0}
    assert client.get("/api/v1/alerts").json()["total"] == 0


def test_alert_event_creates_alert(client, sensor):
    r = post(client, [alert()], sensor)
    assert r.json() == {"stored": 1, "alerts_created": 1}
    items = client.get("/api/v1/alerts").json()["items"]
    assert len(items) == 1
    assert items[0]["title"] == "ET SCAN Nmap Scan"
    assert items[0]["severity"] == "high"
    assert items[0]["hit_count"] == 1


def test_same_alert_twice_merges_into_one(client, sensor):
    first = alert()
    second = alert(timestamp="2026-12-20T09:22:00+00:00")
    r = post(client, [first, second], sensor)      # both inside one request
    assert r.json()["alerts_created"] == 1
    post(client, [alert(timestamp="2026-12-20T09:23:00+00:00")], sensor)   # and in a later request
    items = client.get("/api/v1/alerts").json()["items"]
    assert len(items) == 1
    assert items[0]["hit_count"] == 3


def test_same_alert_after_the_window_is_a_new_alert(client, sensor):
    post(client, [alert()], sensor)
    r = post(client, [alert(timestamp="2026-12-20T10:21:00+00:00")], sensor)   # 1 hour later
    assert r.json()["alerts_created"] == 1
    assert client.get("/api/v1/alerts").json()["total"] == 2


def test_different_source_is_a_different_alert(client, sensor):
    post(client, [alert(), alert(src_ip="192.168.179.99")], sensor)
    assert client.get("/api/v1/alerts").json()["total"] == 2


def test_timestamp_with_offset_is_converted_to_utc(client, sensor):
    post(client, [alert(timestamp="2026-12-20T04:21:00-05:00")], sensor)
    first_seen = client.get("/api/v1/alerts").json()["items"][0]["first_seen"]
    assert first_seen.startswith("2026-12-20T09:21:00")


@pytest.mark.parametrize("bad", [
    flow(event_type="dns"),
    flow(src_ip="999.1.1.1"),
    flow(dst_port=70000),
    flow(severity="catastrophic"),
    flow(timestamp="yesterday"),
    flow(signature="x" * 300),
])
def test_malformed_events_are_rejected(client, sensor, bad):
    assert post(client, [bad], sensor).status_code == 422
    assert client.get("/api/v1/alerts").json()["total"] == 0


def test_empty_and_oversized_batches_are_rejected(client, sensor):
    assert post(client, [], sensor).status_code == 422
    assert post(client, [flow()] * 1001, sensor).status_code == 422