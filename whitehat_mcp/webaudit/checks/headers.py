from __future__ import annotations

import re

from ..model import Finding, Severity

VERSION_RE = re.compile(r"\d+\.\d+")
HSTS_MIN_MAX_AGE = 15552000


def _is_html(response) -> bool:
    return "html" in response.header("content-type", "").lower()


def _finding(fid, title, severity, description, remediation, evidence, url):
    return Finding(
        id=fid,
        title=title,
        severity=severity,
        description=description,
        remediation=remediation,
        evidence=evidence,
        url=url,
        check="headers",
    )


def check(ctx) -> list[Finding]:
    response = ctx.response
    url = ctx.target
    findings: list[Finding] = []

    if ctx.scheme == "https":
        hsts = response.header("strict-transport-security")
        if not hsts:
            findings.append(
                _finding(
                    "missing-hsts",
                    "Missing Strict-Transport-Security header",
                    Severity.HIGH,
                    "The response does not instruct browsers to always use HTTPS. "
                    "Without HSTS a user's first request can be hijacked over plain HTTP.",
                    "Send Strict-Transport-Security: max-age=31536000; includeSubDomains "
                    "once HTTPS works for the whole host.",
                    "No Strict-Transport-Security header in the response.",
                    url,
                )
            )
        else:
            match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
            max_age = int(match.group(1)) if match else 0
            if max_age < HSTS_MIN_MAX_AGE:
                findings.append(
                    _finding(
                        "weak-hsts-maxage",
                        "HSTS max-age is shorter than 180 days",
                        Severity.LOW,
                        "The HSTS policy expires quickly, so browsers stop enforcing HTTPS after a short while.",
                        "Raise max-age to at least 31536000 (one year) and add includeSubDomains.",
                        f"Strict-Transport-Security: {hsts}",
                        url,
                    )
                )
    else:
        findings.append(
            _finding(
                "insecure-http",
                "Target is served over plain HTTP",
                Severity.MEDIUM,
                "The site responds over unencrypted HTTP. Traffic can be read and modified in transit.",
                "Serve the site over HTTPS only and redirect HTTP requests to HTTPS.",
                f"{url} answered over http://",
                url,
            )
        )

    csp = response.header("content-security-policy")

    if _is_html(response):
        if not csp:
            findings.append(
                _finding(
                    "missing-csp",
                    "Missing Content-Security-Policy header",
                    Severity.HIGH,
                    "The page has no Content-Security-Policy, so the browser applies no restriction "
                    "on which scripts run or which sites may frame the page.",
                    "Add a Content-Security-Policy such as default-src 'self'; frame-ancestors 'none'; object-src 'none'.",
                    "No Content-Security-Policy header in the HTML response.",
                    url,
                )
            )
        elif "unsafe-inline" in csp.lower():
            findings.append(
                _finding(
                    "weak-csp-unsafe-inline",
                    "Content-Security-Policy allows 'unsafe-inline'",
                    Severity.LOW,
                    "Allowing 'unsafe-inline' lets injected inline scripts run, which weakens XSS protection.",
                    "Remove 'unsafe-inline' and use nonces or hashes for legitimate inline scripts.",
                    f"Content-Security-Policy: {csp}",
                    url,
                )
            )

        x_frame_options = response.header("x-frame-options")
        csp_frames = "frame-ancestors" in csp.lower()
        if not x_frame_options and not csp_frames:
            findings.append(
                _finding(
                    "missing-clickjacking-protection",
                    "Missing clickjacking protection",
                    Severity.MEDIUM,
                    "Neither X-Frame-Options nor CSP frame-ancestors is set, so any site can embed the page in a frame.",
                    "Set X-Frame-Options: DENY or add frame-ancestors 'none' to the Content-Security-Policy.",
                    "No X-Frame-Options header and no frame-ancestors directive.",
                    url,
                )
            )

        if response.header("x-content-type-options", "").strip().lower() != "nosniff":
            findings.append(
                _finding(
                    "missing-nosniff",
                    "Missing X-Content-Type-Options: nosniff",
                    Severity.LOW,
                    "Without nosniff, browsers may guess content types and execute files served with the wrong type.",
                    "Add X-Content-Type-Options: nosniff to every response.",
                    "X-Content-Type-Options header is missing or not 'nosniff'.",
                    url,
                )
            )

        if not response.header("referrer-policy"):
            findings.append(
                _finding(
                    "missing-referrer-policy",
                    "Missing Referrer-Policy header",
                    Severity.LOW,
                    "Without a Referrer-Policy, full URLs (including query strings and tokens) can leak to other origins.",
                    "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
                    "No Referrer-Policy header in the response.",
                    url,
                )
            )

        if not response.header("permissions-policy"):
            findings.append(
                _finding(
                    "missing-permissions-policy",
                    "Missing Permissions-Policy header",
                    Severity.LOW,
                    "No Permissions-Policy is set, so powerful browser features stay available to embedded content.",
                    "Set Permissions-Policy explicitly, for example: geolocation=(), camera=(), microphone=().",
                    "No Permissions-Policy header in the response.",
                    url,
                )
            )

    server = response.header("server")
    if server and VERSION_RE.search(server):
        findings.append(
            _finding(
                "server-version-disclosure",
                "Server header discloses software version",
                Severity.INFO,
                "The Server header reveals the server software and version, which helps attackers match known exploits.",
                "Remove version information from the Server header.",
                f"Server: {server}",
                url,
            )
        )

    powered_by = response.header("x-powered-by")
    if powered_by:
        findings.append(
            _finding(
                "x-powered-by-disclosure",
                "X-Powered-By header discloses the backend stack",
                Severity.INFO,
                "The X-Powered-By header tells attackers which framework or runtime serves the site.",
                "Disable the X-Powered-By header at the application or web server level.",
                f"X-Powered-By: {powered_by}",
                url,
            )
        )

    return findings
