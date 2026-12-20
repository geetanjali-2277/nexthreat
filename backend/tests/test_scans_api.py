import pytest

LAB = "192.168.56.0/24"


def authorize(client, cidr=LAB):
    return client.post("/api/v1/networks", json={"cidr": cidr})


@pytest.mark.parametrize("cidr", ["8.8.8.0/24", "10.0.0.0/8", "127.0.0.0/24", "nonsense"])
def test_bad_networks_rejected(client, cidr):
    assert authorize(client, cidr).status_code == 422


def test_network_can_be_authorized_once(client):
    assert authorize(client).status_code == 201
    assert authorize(client).status_code == 409


@pytest.mark.parametrize("target", ["8.8.8.8", "127.0.0.1", "169.254.169.254",
                                    "10.0.0.5", "192.168.56.5; whoami"])
def test_bad_targets_rejected(client, target):
    authorize(client)
    r = client.post("/api/v1/scans", json={"target": target, "profile": "quick"})
    assert r.status_code == 400


def test_unknown_profile_rejected(client):
    authorize(client)
    r = client.post("/api/v1/scans", json={"target": "192.168.56.0/24", "profile": "evil"})
    assert r.status_code == 422


def test_scan_completes_and_devices_appear(client):
    authorize(client)
    r = client.post("/api/v1/scans", json={"target": LAB, "profile": "quick"})
    assert r.status_code == 202
    sid = r.json()["id"]
    detail = client.get(f"/api/v1/scans/{sid}").json()
    assert detail["status"] == "completed"
    assert detail["hosts_found"] == 2
    assert len(detail["results"]) == 3
    devices = client.get("/api/v1/devices").json()
    assert devices["total"] == 2
    one = client.get(f"/api/v1/devices/{devices['items'][0]['id']}").json()
    assert len(one["ports"]) >= 1
    assert client.get("/api/v1/devices/9999").status_code == 404
    assert client.get("/api/v1/scans/9999").status_code == 404


def test_one_scan_at_a_time(client, db_session_factory):
    from app.models import Scan
    authorize(client)
    db = db_session_factory()
    db.add(Scan(target=LAB, profile="quick", status="running"))
    db.commit()
    r = client.post("/api/v1/scans", json={"target": LAB, "profile": "quick"})
    assert r.status_code == 409


def test_device_search_and_paging(client):
    authorize(client)
    client.post("/api/v1/scans", json={"target": LAB, "profile": "quick"})
    assert client.get("/api/v1/devices?q=101").json()["total"] == 1
    assert client.get("/api/v1/devices?q=meta").json()["total"] == 1
    assert len(client.get("/api/v1/devices?page_size=1").json()["items"]) == 1
    assert client.get("/api/v1/devices?page_size=500").status_code == 422


def test_health_and_headers(client):
    r = client.get("/health")
    assert r.json() == {"status": "ok"}
    assert r.headers["x-content-type-options"] == "nosniff"