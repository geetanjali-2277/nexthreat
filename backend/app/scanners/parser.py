from dataclasses import dataclass, field
import xml.etree.ElementTree as ET


@dataclass(frozen=True)
class PortResult:
    port: int
    protocol: str
    state: str
    service: str | None = None
    product: str | None = None
    version: str | None = None


@dataclass(frozen=True)
class HostResult:
    ip: str
    status: str
    mac: str | None = None
    hostnames: list[str] = field(default_factory=list)
    ports: list[PortResult] = field(default_factory=list)


def parse_nmap_xml(xml_content: str) -> list[HostResult]:
    if not xml_content or not xml_content.strip():
        raise ValueError("empty Nmap XML input")

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as exc:
        raise ValueError(f"malformed Nmap XML: {exc}") from exc

    hosts: list[HostResult] = []

    for host_el in root.findall("host"):
        ipv4: str | None = None
        mac: str | None = None

        for addr_el in host_el.findall("address"):
            addr_type = addr_el.get("addrtype")
            addr_val = addr_el.get("addr")
            if addr_type == "ipv4" and addr_val:
                ipv4 = addr_val
            elif addr_type == "mac" and addr_val:
                mac = addr_val

        if not ipv4:
            continue

        status_el = host_el.find("status")
        status = status_el.get("state", "unknown") if status_el is not None else "unknown"

        hostnames: list[str] = []
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            for hn_el in hostnames_el.findall("hostname"):
                hn_name = hn_el.get("name")
                if hn_name:
                    hostnames.append(hn_name)

        ports: list[PortResult] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                portid_raw = port_el.get("portid")
                protocol = port_el.get("protocol", "tcp")
                if portid_raw is None:
                    continue

                state_el = port_el.find("state")
                state = state_el.get("state", "unknown") if state_el is not None else "unknown"

                service_el = port_el.find("service")
                service_name = service_el.get("name") if service_el is not None else None
                product = service_el.get("product") if service_el is not None else None
                version = service_el.get("version") if service_el is not None else None

                ports.append(
                    PortResult(
                        port=int(portid_raw),
                        protocol=protocol,
                        state=state,
                        service=service_name,
                        product=product,
                        version=version,
                    )
                )

        hosts.append(
            HostResult(
                ip=ipv4,
                status=status,
                mac=mac,
                hostnames=hostnames,
                ports=ports,
            )
        )

    return hosts