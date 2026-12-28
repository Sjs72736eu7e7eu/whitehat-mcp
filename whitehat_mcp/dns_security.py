"""Centralized DNS security layer: resolution, address classification and decision logging."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
from datetime import datetime, timezone
from pathlib import Path

LOCAL_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


class DNSSecurityError(ValueError):
    """Raised when a host cannot be resolved safely."""


def canonical_ip(address: str) -> str:
    """Normalize an address: strip zone ids and map IPv4-mapped IPv6 (::ffff:127.0.0.1) to IPv4."""
    address = address.strip().strip("[]")
    if "%" in address:
        address = address.split("%", 1)[0]
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)


def classify(address: str) -> str:
    """Classify an address as loopback, link_local, multicast, unspecified, reserved, private or global."""
    ip = ipaddress.ip_address(canonical_ip(address))
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_reserved:
        return "reserved"
    if ip.is_private:
        return "private"
    return "global"


def resolve(host: str) -> list[str]:
    """Resolve a host to all canonical IPv4/IPv6 addresses it currently maps to."""
    host = host.strip().strip("[]")
    try:
        return [canonical_ip(host)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DNSSecurityError(f"could not resolve {host}: {exc}") from exc
    addresses = sorted({canonical_ip(info[4][0]) for info in infos})
    if not addresses:
        raise DNSSecurityError(f"could not resolve {host}")
    return addresses


def _log_path() -> Path:
    raw = os.environ.get("WHITEHAT_DNS_LOG", "").strip()
    if raw:
        return Path(raw).expanduser()
    scan_dir = Path(os.environ.get("WHITEHAT_SCAN_DIR", "~/.config/whitehat-mcp/scans")).expanduser()
    return scan_dir / "dns_decisions.jsonl"


def log_decision(host: str, addresses, decision: str, reason: str = "") -> None:
    """Append a DNS decision record to the JSONL decision log. Never raises."""
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "host": host,
        "addresses": list(addresses),
        "decision": decision,
        "reason": reason,
    }
    try:
        path = _log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")
    except OSError:
        pass
