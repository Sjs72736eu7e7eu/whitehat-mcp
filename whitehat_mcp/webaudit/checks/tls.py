from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from ..model import Finding, Severity

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def _days_until(not_after: str) -> int:
    expiry = ssl.cert_time_to_seconds(not_after)
    return int((expiry - datetime.now(timezone.utc).timestamp()) / 86400)


def _unverified_version(host: str, port: int, timeout: float, address: str = "") -> str:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((address or host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.version() or ""
    except (OSError, ssl.SSLError):
        return ""


def check(ctx) -> list[Finding]:
    parsed = urlsplit(ctx.target)
    if parsed.scheme.lower() != "https":
        return []
    host = parsed.hostname or ""
    port = parsed.port or 443

    findings: list[Finding] = []
    version = ""
    certificate = None

    pinned = ""
    validator = getattr(ctx, "url_validator", None)
    if validator is not None:
        try:
            addresses = validator(ctx.target)
        except Exception:  # noqa: BLE001 - an unauthorised target is never contacted
            return []
        if not addresses:
            return []
        pinned = str(addresses[0])

    context = ssl.create_default_context()
    try:
        with socket.create_connection((pinned or host, port), timeout=ctx.timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                version = ssock.version() or ""
                certificate = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        message = getattr(exc, "verify_message", "") or str(exc)
        lower = message.lower()
        if "self-signed" in lower or "self signed" in lower:
            findings.append(
                Finding(
                    id="tls-self-signed-certificate",
                    title="TLS certificate is self-signed",
                    severity=Severity.HIGH,
                    description="The certificate is not issued by a trusted authority, so clients cannot verify the server identity.",
                    remediation="Use a certificate from a publicly trusted CA (for example Let's Encrypt).",
                    evidence=f"TLS verification failed: {message}",
                    url=ctx.target,
                    check="tls",
                )
            )
        elif "expired" in lower:
            findings.append(
                Finding(
                    id="tls-certificate-expired",
                    title="TLS certificate is expired",
                    severity=Severity.HIGH,
                    description="Browsers reject an expired certificate and show a full-page warning to users.",
                    remediation="Renew the certificate and automate renewal.",
                    evidence=f"TLS verification failed: {message}",
                    url=ctx.target,
                    check="tls",
                )
            )
        elif "hostname" in lower or "mismatch" in lower:
            findings.append(
                Finding(
                    id="tls-hostname-mismatch",
                    title="TLS certificate does not match the hostname",
                    severity=Severity.HIGH,
                    description="The certificate is issued for a different name than the scanned host, so browsers warn users.",
                    remediation="Install a certificate whose subject or SAN covers this hostname.",
                    evidence=f"TLS verification failed: {message}",
                    url=ctx.target,
                    check="tls",
                )
            )
        else:
            findings.append(
                Finding(
                    id="tls-certificate-invalid",
                    title="TLS certificate is not trusted",
                    severity=Severity.MEDIUM,
                    description="Certificate verification failed against the system trust store.",
                    remediation="Install a valid certificate chain from a trusted CA.",
                    evidence=f"TLS verification failed: {message}",
                    url=ctx.target,
                    check="tls",
                )
            )
        version = _unverified_version(host, port, ctx.timeout, pinned)
    except (OSError, ssl.SSLError) as exc:
        return [
            Finding(
                id="tls-connection-failed",
                title="Could not establish a TLS connection",
                severity=Severity.MEDIUM,
                description="The TLS handshake failed, so the site may be unreachable or broken over HTTPS.",
                remediation="Check the TLS configuration of the server.",
                evidence=str(exc),
                url=ctx.target,
                check="tls",
            )
        ]

    if version in WEAK_PROTOCOLS:
        findings.append(
            Finding(
                id="tls-outdated-protocol",
                title=f"Outdated TLS protocol negotiated ({version})",
                severity=Severity.HIGH,
                description="The server negotiated an obsolete TLS version that is considered insecure.",
                remediation="Disable everything below TLS 1.2 (preferably allow only TLS 1.2 and 1.3).",
                evidence=f"Negotiated protocol: {version}",
                url=ctx.target,
                check="tls",
            )
        )

    if certificate:
        not_after = certificate.get("notAfter")
        if not_after:
            days = _days_until(not_after)
            if days < 0:
                findings.append(
                    Finding(
                        id="tls-certificate-expired",
                        title="TLS certificate is expired",
                        severity=Severity.HIGH,
                        description="Browsers reject an expired certificate and show a full-page warning to users.",
                        remediation="Renew the certificate and automate renewal.",
                        evidence=f"Certificate expired {abs(days)} day(s) ago ({not_after})",
                        url=ctx.target,
                        check="tls",
                    )
                )
            elif days < 14:
                findings.append(
                    Finding(
                        id="tls-certificate-expiring-soon",
                        title="TLS certificate expires soon",
                        severity=Severity.MEDIUM,
                        description="The certificate expires in under two weeks; an expired certificate breaks trust.",
                        remediation="Renew the certificate before it expires.",
                        evidence=f"Certificate expires in {days} day(s) ({not_after})",
                        url=ctx.target,
                        check="tls",
                    )
                )
            elif days < 30:
                findings.append(
                    Finding(
                        id="tls-certificate-expiring-soon",
                        title="TLS certificate expires soon",
                        severity=Severity.LOW,
                        description="The certificate expires in under thirty days.",
                        remediation="Plan the renewal so the certificate does not lapse.",
                        evidence=f"Certificate expires in {days} day(s) ({not_after})",
                        url=ctx.target,
                        check="tls",
                    )
                )

    return findings
