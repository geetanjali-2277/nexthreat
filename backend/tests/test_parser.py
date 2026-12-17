from pathlib import Path
import pytest

from app.scanners.parser import parse_nmap_xml

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "nmap_scan.xml"


def test_parse_sample_scan_fixture():
    xml_text = FIXTURE_PATH.read_text(encoding="utf-8")
    hosts = parse_nmap_xml(xml_text)

    assert len(hosts) == 1
    host = hosts[0]
    assert host.ip == "192.168.179.128"
    assert host.status == "up"
    assert host.mac is None
    assert host.hostnames == []
    assert host.ports == []


def test_parse_host_with_open_port_and_service():
    xml_text = """<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="192.168.179.130" addrtype="ipv4"/>
        <address addr="00:0C:29:11:22:33" addrtype="mac"/>
        <hostnames><hostname name="target.lab" type="PTR"/></hostnames>
        <ports>
          <port protocol="tcp" portid="22">
            <state state="open"/>
            <service name="ssh" product="OpenSSH" version="9.2p1"/>
          </port>
        </ports>
      </host>
    </nmaprun>
    """
    hosts = parse_nmap_xml(xml_text)
    assert len(hosts) == 1
    assert hosts[0].mac == "00:0C:29:11:22:33"
    assert hosts[0].hostnames == ["target.lab"]
    assert len(hosts[0].ports) == 1
    p = hosts[0].ports[0]
    assert (p.port, p.protocol, p.state, p.service, p.product, p.version) == (
        22,
        "tcp",
        "open",
        "ssh",
        "OpenSSH",
        "9.2p1",
    )


@pytest.mark.parametrize("bad_xml", ["", "   ", "<nmaprun><host><status></nmaprun>"])
def test_parse_invalid_xml_raises_value_error(bad_xml):
    with pytest.raises(ValueError):
        parse_nmap_xml(bad_xml)