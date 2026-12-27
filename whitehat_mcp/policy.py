"""Centralized authorization and scope enforcement for every whitehat-mcp tool.

The policy is configured through environment variables:

* `WHITEHAT_ALLOWED_TARGETS` - comma separated allowlist of hosts, `*.example.com` wildcards,
  IP addresses or CIDR ranges. Empty means default-deny.
* `WHITEHAT_ALLOW_PRIVATE` - `1` permits private, reserved and link-local addresses (RFC 1918, etc.).
* `WHITEHAT_ALLOW_LOCALHOST` - `1` permits loopback targets such as 127.0.0.1 or localhost.

Every tool calls `ScopePolicy.from_env().enforce(target)` before it touches the network.
"""

from __future__ import annotations

import ipaddress
import os
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

TRUTHY = {"1", "true", "yes", "on"}
LOCAL_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


class ScopeError(ValueError):
    """Raised when a target is outside the configured scope or blocked by SSRF rules."""


def _parse_allowlist(raw: str) -> tuple[str, ...]:
    return tuple(part.strip().lower() for part in raw.split(",") if part.strip())


def extract_host(target: str) -> str:
    """Return the lowercased host part of a URL, host or host:port string."""
    target = (target or "").strip()
    if not target:
        raise ScopeError("empty target")
    if "://" in target:
        parts = urlsplit(target)
        if parts.scheme.lower() not in ("http", "https"):
            raise ScopeError(f"unsupported scheme: {parts.scheme!r}")
        host = parts.hostname or ""
    else:
        host = target.split("/")[0]
        if host.startswith("["):
            host = host[1:].split("]")[0]
        elif host.count(":") == 1:
            host = host.split(":")[0]
    host = host.strip().lower().rstrip(".")
    if not host or any(ch.isspace() for ch in host):
        raise ScopeError(f"invalid target host: {target!r}")
    return host


def resolve_addresses(host: str) -> list[str]:
    """Resolve a host to every IPv4/IPv6 address it currently maps to."""
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ScopeError(f"could not resolve {host}: {exc}") from exc
    addresses = sorted({info[4][0] for info in infos})
    if not addresses:
        raise ScopeError(f"could not resolve {host}")
    return addresses


def _is_private(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return bool(
        ip.is_private
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def _matches_host(host: str, pattern: str) -> bool:
    if pattern == "*" or pattern == host:
        return True
    if pattern.startswith("*.") and host.endswith(pattern[1:]):
        return True
    if host.endswith("." + pattern):
        return True
    try:
        return ipaddress.ip_address(host) in ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return False


@dataclass(frozen=True)
class ScopePolicy:
    allowed: tuple[str, ...] = ()
    allow_private: bool = False
    allow_localhost: bool = False

    @classmethod
    def from_env(cls) -> "ScopePolicy":
        return cls(
            allowed=_parse_allowlist(os.environ.get("WHITEHAT_ALLOWED_TARGETS", "")),
            allow_private=os.environ.get("WHITEHAT_ALLOW_PRIVATE", "").strip().lower() in TRUTHY,
            allow_localhost=os.environ.get("WHITEHAT_ALLOW_LOCALHOST", "").strip().lower() in TRUTHY,
        )

    def allows_host(self, host: str) -> bool:
        host = host.strip().lower().rstrip(".")
        return any(_matches_host(host, pattern) for pattern in self.allowed)

    def enforce(self, target: str) -> str:
        """Validate a target against the allowlist and SSRF rules; return its host or raise ScopeError."""
        host = extract_host(target)
        addresses = resolve_addresses(host)
        loopback = host in LOCAL_NAMES or host.endswith(".localhost") or any(
            ipaddress.ip_address(address).is_loopback for address in addresses
        )
        if loopback and not self.allow_localhost:
            raise ScopeError(
                f"localhost targets are blocked; set WHITEHAT_ALLOW_LOCALHOST=1 to permit {host}"
            )
        blocked = [
            address
            for address in addresses
            if _is_private(address) and not ipaddress.ip_address(address).is_loopback
        ]
        if blocked and not self.allow_private:
            raise ScopeError(
                "private or reserved addresses are blocked ("
                + ", ".join(blocked)
                + "); set WHITEHAT_ALLOW_PRIVATE=1 to permit"
            )
        if not (self.allows_host(host) or any(self.allows_host(address) for address in addresses)):
            raise ScopeError(
                f"target {host} is not in the allowlist; set WHITEHAT_ALLOWED_TARGETS to permit it"
            )
        return host

    def describe(self) -> dict:
        return {
            "allowed_targets": list(self.allowed),
            "allow_private": self.allow_private,
            "allow_localhost": self.allow_localhost,
        }
