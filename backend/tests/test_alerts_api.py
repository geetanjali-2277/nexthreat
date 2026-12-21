import pytest

from app.models import Alert


@pytest.fixture()
def three_alerts(db_session_factory):
    db = db_session_factory()
    db.add_all([
        Alert(alert_type="port_scan", title="Possible Port Scan", severity="high", src_ip="1.1.1.1"),
        Alert(alert_type="new_device", title="New Device Detected", severity="medium", src_ip="2.2.2.2"),
        Alert(alert_type="suricata", title="ET SCAN", severity="medium", src_ip="3.3.3.3", status="resolved"),
    ])
    db.commit()


def test_no_filter_returns_everything(client, three_alerts):
    assert client.get("/api/v1/alerts").json()["total"] == 3


@pytest.mark.parametrize("query,expected", [
    ("severity=medium", 2), ("severity=high", 1), ("severity=critical", 0),
    ("status=open", 2), ("status=resolved", 1),
    ("alert_type=port_scan", 1), ("severity=medium&status=open", 1),
])
def test_filters(client, three_alerts, query, expected):
    assert client.get(f"/api/v1/alerts?{query}").json()["total"] == expected


@pytest.mark.parametrize("query", ["severity=bad", "status=bad", "alert_type=bad", "page_size=500", "page=0"])
def test_bad_filter_values_are_422(client, three_alerts, query):
    assert client.get(f"/api/v1/alerts?{query}").status_code == 422


def test_get_one_alert_and_404(client, three_alerts):
    assert client.get("/api/v1/alerts/1").json()["title"] == "Possible Port Scan"
    assert client.get("/api/v1/alerts/999").status_code == 404


def test_patch_status(client, three_alerts):
    r = client.patch("/api/v1/alerts/1", json={"status": "acknowledged"})
    assert r.status_code == 200 and r.json()["status"] == "acknowledged"
    assert client.get("/api/v1/alerts?status=acknowledged").json()["total"] == 1


def test_patch_rejects_bad_status_and_missing_alert(client, three_alerts):
    assert client.patch("/api/v1/alerts/1", json={"status": "deleted"}).status_code == 422
    assert client.patch("/api/v1/alerts/999", json={"status": "open"}).status_code == 404