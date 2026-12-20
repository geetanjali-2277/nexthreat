from pathlib import Path

import pytest

from sensor.eve_parser import parse_eve_file, parse_eve_line


FLOW_LINE = '{"timestamp":"2026-12-20T04:20:27.189785-0500","flow_id":473249444698811,"in_iface":"eth0","event_type":"flow","src_ip":"192.168.179.128","src_port":48292,"dest_ip":"192.168.179.2","dest_port":53,"ip_v":4,"proto":"UDP","app_proto":"dns","flow":{"pkts_toserver":1,"pkts_toclient":1,"bytes_toserver":88,"bytes_toclient":165,"start":"2026-12-20T04:20:09.700010-0500","end":"2026-12-20T04:20:09.725211-0500","age":0,"state":"established","reason":"shutdown","alerted":false,"tx_cnt":2}}'

ALERT_LINE = '{"timestamp":"2026-12-20T04:21:00.100000-0500","event_type":"alert","src_ip":"192.168.179.128","src_port":40000,"dest_ip":"192.168.179.130","dest_port":80,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2100498,"rev":7,"signature":"GPL ATTACK_RESPONSE id check returned root","category":"Potentially Bad Traffic","severity":2}}'


def test_flow_line_is_normalized():
    e = parse_eve_line(FLOW_LINE)
    assert e["event_type"] == "flow"
    assert e["src_ip"] == "192.168.179.128"
    assert e["dst_ip"] == "192.168.179.2"      # dest_ip becomes dst_ip
    assert e["dst_port"] == 53
    assert e["protocol"] == "UDP"
    assert e["severity"] == "info"
    assert e["timestamp"] == "2026-12-20T09:20:27.189785+00:00"   # -0500 converted to UTC


def test_alert_line_is_normalized():
    e = parse_eve_line(ALERT_LINE)
    assert e["event_type"] == "alert"
    assert e["signature"] == "GPL ATTACK_RESPONSE id check returned root"
    assert e["severity"] == "medium"           # Suricata severity 2


@pytest.mark.parametrize("line", [
    "", "   ", "not json", "[1, 2]", "{}",
    '{"event_type":"dns","timestamp":"2026-12-20T04:20:27.1-0500"}',   # type we ignore
    '{"event_type":"alert","timestamp":"bad-date","alert":{"signature":"x"}}',
    '{"event_type":"alert","timestamp":"2026-12-20T04:20:27.1-0500"}',  # alert part missing
])
def test_bad_or_ignored_lines_return_none(line):
    assert parse_eve_line(line) is None


def test_file_counts_skipped_lines(tmp_path):
    f = tmp_path / "eve.json"
    f.write_text("\n".join([FLOW_LINE, "garbage", ALERT_LINE, ""]), encoding="utf-8")
    events, skipped = parse_eve_file(f)
    assert len(events) == 2
    assert skipped == 1


FIXTURES = Path(__file__).resolve().parents[2] / "backend" / "tests" / "fixtures"


@pytest.mark.parametrize("name", ["eve_normal.json", "eve_portscan.json"])
def test_your_real_fixture_files_parse(name):
    path = FIXTURES / name
    if not path.exists():
        pytest.skip(f"{name} not created yet")
    events, _ = parse_eve_file(path)
    assert len(events) > 0
    assert all(e["event_type"] in ("alert", "flow") for e in events)

def test_file_saved_with_a_windows_bom_still_parses(tmp_path):
    f = tmp_path / "eve.json"
    f.write_text(ALERT_LINE + "\n", encoding="utf-8-sig")   # what Windows PowerShell writes
    events, skipped = parse_eve_file(f)
    assert len(events) == 1 and skipped == 0