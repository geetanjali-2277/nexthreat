import ipaddress


def validate_target(target: str, allowed_cidrs: list[str]) -> str:
    try:
        network = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError as exc:
        raise ValueError("invalid target; provide an IP address or CIDR network") from exc

    if (
        not network.is_private
        or network.is_loopback
        or network.is_link_local
        or network.is_multicast
        or network.is_unspecified
        or network.is_reserved
    ):
        raise ValueError("target not allowed")
    if network.num_addresses > 256:
        raise ValueError("range too large (maximum /24)")

    authorized_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for cidr in allowed_cidrs:
        try:
            authorized_networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid authorized network: {cidr}") from exc

    if not any(
        authorized.version == network.version and network.subnet_of(authorized)
        for authorized in authorized_networks
    ):
        raise ValueError("target outside authorized networks")

    return str(network)