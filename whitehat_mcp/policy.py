"""Centralized authorization and scope enforcement for every whitehat-mcp tool.

Configuration:

* `WHITEHAT_ALLOWED_TARGETS` — allowlist of hosts, `*.example.com` wildcards, IPs or CIDRs. Empty = default-deny.
* `WHITEHAT_ALLOWED_IPS` — optional additional allowlist of IPs/CIDRs for resolved addresses.
* `WHITEHAT_ALLOW_PRIVATE` — `1` permits private, reserve, link-local and multicast addresses.
* `WHITEHAT_ALLOW_LOCALHOST` — `1` permits loopback targets such as 127.0.0.1 or localhost.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import dns_security

TRUTHY = {"1", "true", "yes", "on"}
LOCAL_NAMES = dns_security.LOCAL_NAMES
_DISALLOWED_KINDS = ("private", "link_local", "reserved", "multicast", "unspecified", "cgnat")


class ScopeError(ValueError):
    """Raised when a target is outside the configured scope or blocked by SSRF rules."""


def _parse_list(raw: str) -> tuple[str, ...]:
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
    """Resolve a host through the centralized DNS security layer."""
    try:
        return dns_security.resolve(host)
    except dns_security.DNSSecurityError as exc:
        raise ScopeError(str(exc)) from exc


def _matches_pattern(host: str, pattern: str) -> bool:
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
    allowed_ips: tuple[str, ...] = ()
    allow_private: bool = False
    allow_localhost: bool = False

    @classmethod
    def from_env(cls) -> "ScopePolicy":
        return cls(
            allowed=_parse_list(os.environ.get("WHITEHAT_ALLOWED_TARGETS", "")),
            allowed_ips=_parse_list(os.environ.get("WHITEHAT_ALLOWED_IPS", "")),
            allow_private=os.environ.get("WHITEHAT_ALLOW_PRIVATE", "").strip().lower() in TRUTHY,
            allow_localhost=os.environ.get("WHITEHAT_ALLOW_LOCALHOST", "").strip().lower() in TRUTHY,
        )

    def allows_host(self, host: str) -> bool:
        host = host.strip().lower().rstrip(".")
        return any(_matches_pattern(host, pattern) for pattern in self.allowed)

    def allows_ip(self, address: str) -> bool:
        address = dns_security.canonical_ip(address)
        return any(_matches_pattern(address, pattern) for pattern in self.allowed_ips)

    def enforce(self, target: str) -> str:
        """Validate a target against the allowlist and SSRF rules; return its host or raise ScopeError."""
        host, _addresses = self.enforce_resolved(target)
        return host

    def enforce_resolved(self, target: str) -> tuple[str, list[str]]:
        """Validate a target and return the host together with the exact addresses that were authorised.

        Callers that open a connection must connect only to the returned addresses so that the
        address checked by the policy is the address actually used (no second DNS lookup).
        """
        host = extract_host(target)
        try:
            addresses = dns_security.resolve(host)
        except dns_security.DNSSecurityError as exc:
            dns_security.log_decision(host, [], "blocked", str(exc))
            raise ScopeError(str(exc)) from exc

        kinds = {address: dns_security.classify(address) for address in addresses}
        loopback = host in LOCAL_NAMES or host.endswith(".localhost") or "loopback" in kinds.values()
        if loopback and not self.allow_localhost:
            reason = f"localhost targets are blocked; set WHITEHAT_ALLOW_LOCALHOST=1 to permit {host}"
            dns_security.log_decision(host, addresses, "blocked", reason)
            raise ScopeError(reason)

        blocked = [
            address for address, kind in kinds.items() if kind in _DISALLOWED_KINDS and not self.allow_private
        ]
        if blocked:
            reason = (
                "private or reserved addresses are blocked ("
                + ", ".join(f"{address} [{kinds[address]}]" for address in blocked)
                + "); set WHITEHAT_ALLOW_PRIVATE=1 to permit"
            )
            dns_security.log_decision(host, addresses, "blocked", reason)
            raise ScopeError(reason)

        allowed = self.allows_host(host) or any(self.allows_host(address) for address in addresses)
        allowed = allowed or any(self.allows_ip(address) for address in addresses)
        if not allowed:
            reason = f"target {host} is not in the allowlist; set WHITEHAT_ALLOWED_TARGETS to permit it"
            dns_security.log_decision(host, addresses, "blocked", reason)
            raise ScopeError(reason)

        dns_security.log_decision(host, addresses, "allowed", "policy passed")
        return host, list(addresses)

    def describe(self) -> dict:
        return {
            "allowed_targets": list(self.allowed),
            "allowed_ips": list(self.allowed_ips),
            "allow_private": self.allow_private,
            "allow_localhost": self.allow_localhost,
        }
