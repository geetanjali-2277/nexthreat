import ipaddress
import shutil
import subprocess

PROFILES: dict[str, list[str]] = {
    "discovery": ["-sn"],
    "quick": ["-sT", "--top-ports", "100"],
    "services": ["-sT", "-sV", "--top-ports", "100"],
}


class ScanError(RuntimeError):
    """Raised when Nmap fails or times out during execution."""


def run_scan(target: str, profile: str, allowed: list[str], timeout: int = 300) -> str:
    if profile not in PROFILES:
        raise ValueError(f"unknown scan profile: {profile}")

    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid target: {target}") from exc

    if (
        not net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_unspecified
        or net.is_reserved
    ):
        raise ValueError("target not allowed")

    if net.num_addresses > 256:
        raise ValueError("range too large (maximum /24)")

    allowed_nets = [ipaddress.ip_network(entry, strict=False) for entry in allowed]
    if not any(
        allowed_net.version == net.version and net.subnet_of(allowed_net)
        for allowed_net in allowed_nets
    ):
        raise ValueError("target outside authorized networks")

    if shutil.which("nmap") is None:
        raise ScanError("nmap binary not found in PATH")

    cmd = ["nmap", *PROFILES[profile], "-oX", "-", str(net)]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanError(f"nmap scan timed out after {timeout}s") from exc

    if result.returncode != 0:
        stderr_msg = result.stderr.strip() or "unknown error"
        raise ScanError(f"nmap exited with code {result.returncode}: {stderr_msg}")

    return result.stdout