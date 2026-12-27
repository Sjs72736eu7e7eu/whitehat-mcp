from __future__ import annotations

from ..model import Finding, Severity

ATTACKER_ORIGIN = "https://evil.example"


def check(ctx) -> list[Finding]:
    result = ctx.fetch(ctx.target, headers={"Origin": ATTACKER_ORIGIN})
    if not result.ok:
        return []

    acao = result.header("access-control-allow-origin")
    acac = result.header("access-control-allow-credentials", "").strip().lower()
    evidence = (
        f"Access-Control-Allow-Origin: {acao or '<absent>'}; "
        f"Access-Control-Allow-Credentials: {acac or '<absent>'}"
    )

    def finding(fid, title, severity, description, remediation):
        return Finding(
            id=fid,
            title=title,
            severity=severity,
            description=description,
            remediation=remediation,
            evidence=evidence,
            url=ctx.target,
            check="cors",
        )

    if acao == "null":
        return [
            finding(
                "cors-null-origin-allowed",
                "CORS allows the null origin",
                Severity.HIGH,
                "The server allows the 'null' origin. Any sandboxed iframe or data: URL can then read responses.",
                "Allow only an explicit list of trusted origins and never reflect the Origin header blindly.",
            )
        ]
    if acao == ATTACKER_ORIGIN and acac == "true":
        return [
            finding(
                "cors-reflected-with-credentials",
                "Arbitrary origin reflected with credentials",
                Severity.HIGH,
                "The server reflected an attacker-controlled Origin and allows credentials. "
                "Any website can read authenticated responses from this endpoint.",
                "Allow only an explicit list of trusted origins, never reflect Origin, and disable credentials unless required.",
            )
        ]
    if acao == ATTACKER_ORIGIN:
        return [
            finding(
                "cors-arbitrary-origin",
                "Arbitrary origin reflected in CORS",
                Severity.MEDIUM,
                "The server reflects any Origin header. Any website can read non-credentialed responses from it.",
                "Allow only an explicit list of trusted origins instead of reflecting the Origin header.",
            )
        ]
    if acao == "*":
        severity = Severity.MEDIUM if acac == "true" else Severity.LOW
        return [
            finding(
                "cors-wildcard-origin",
                "CORS allows any origin",
                severity,
                "Access-Control-Allow-Origin is '*', so any website can read public responses from this endpoint.",
                "Restrict CORS to the origins that actually need access.",
            )
        ]
    return []
