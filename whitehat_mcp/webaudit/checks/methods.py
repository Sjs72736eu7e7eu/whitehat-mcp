from __future__ import annotations

from ..model import Finding, Severity


def check(ctx) -> list[Finding]:
    result = ctx.fetch(ctx.target, method="OPTIONS")
    if not result.ok:
        return []

    allow = result.header("allow")
    methods = sorted({m.strip().upper() for m in allow.split(",") if m.strip()})
    if not methods:
        return []

    findings: list[Finding] = []
    evidence = "Allow: " + ", ".join(methods)

    if "TRACE" in methods:
        findings.append(
            Finding(
                id="trace-method-enabled",
                title="HTTP TRACE method is enabled",
                severity=Severity.MEDIUM,
                description="TRACE echoes request headers back to the client and enables Cross-Site Tracing (XST).",
                remediation="Disable TRACE on the web server (for Apache: TraceEnable off).",
                evidence=evidence,
                url=ctx.target,
                check="methods",
            )
        )

    risky = [method for method in ("PUT", "DELETE", "PATCH") if method in methods]
    if risky:
        findings.append(
            Finding(
                id="risky-methods-advertised",
                title="Potentially risky HTTP methods are advertised",
                severity=Severity.LOW,
                description=(
                    "The server advertises write methods (" + ", ".join(risky) + "). "
                    "If they are not strictly required, they widen the attack surface."
                ),
                remediation="Disable HTTP methods the application does not need.",
                evidence=evidence,
                url=ctx.target,
                check="methods",
            )
        )

    return findings
