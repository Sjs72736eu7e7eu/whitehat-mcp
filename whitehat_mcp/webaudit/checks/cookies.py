from __future__ import annotations

from ..model import Finding, Severity

SESSION_HINTS = ("session", "sess", "sid", "token", "auth", "jwt", "remember", "login")


def _parse_set_cookie(raw: str):
    parts = [part.strip() for part in raw.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, value = parts[0].split("=", 1)
    attrs: dict[str, str] = {}
    for part in parts[1:]:
        if not part:
            continue
        if "=" in part:
            key, val = part.split("=", 1)
            attrs[key.strip().lower()] = val.strip()
        else:
            attrs[part.strip().lower()] = ""
    return name.strip(), value.strip(), attrs


def check(ctx) -> list[Finding]:
    findings: list[Finding] = []
    is_https = ctx.scheme == "https"

    for raw in ctx.response.headers_all("set-cookie"):
        parsed = _parse_set_cookie(raw)
        if not parsed:
            continue
        name, _value, attrs = parsed
        missing: list[str] = []
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if is_https and "secure" not in attrs:
            missing.append("Secure")
        samesite = attrs.get("samesite", "")
        if not samesite or samesite.lower() not in ("strict", "lax", "none"):
            missing.append("SameSite")
        if not missing:
            continue

        lower_name = name.lower()
        is_session = any(hint in lower_name for hint in SESSION_HINTS)
        if is_session and ("HttpOnly" in missing or "Secure" in missing):
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        findings.append(
            Finding(
                id="cookie-missing-flags",
                title=f"Cookie '{name}' is missing security attributes",
                severity=severity,
                description=(
                    f"Cookie '{name}' is set without: {', '.join(missing)}. "
                    "Cookies without these attributes are easier to steal through XSS or a network attacker."
                ),
                remediation="Set cookies with HttpOnly, Secure and SameSite=Lax (or Strict).",
                evidence=f"Set-Cookie: {name}=... is missing {', '.join(missing)}",
                url=ctx.target,
                check="cookies",
            )
        )

    return findings
