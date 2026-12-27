from __future__ import annotations

from datetime import datetime, timezone

SEVERITIES = ("critical", "high", "medium", "low", "info")
_RANK = {severity: index for index, severity in enumerate(SEVERITIES)}
WEIGHTS = {"critical": 25, "high": 12, "medium": 6, "low": 2, "info": 0}


def normalize_finding(
    *,
    fid: str,
    title: str,
    severity: str,
    description: str = "",
    remediation: str = "",
    evidence: str = "",
    url: str = "",
    tool: str = "",
    check: str = "",
) -> dict:
    severity = (severity or "info").strip().lower()
    if severity not in _RANK:
        severity = "info"
    return {
        "id": fid,
        "title": title,
        "severity": severity,
        "description": description,
        "remediation": remediation,
        "evidence": evidence,
        "url": url,
        "tool": tool,
        "check": check,
    }


def score_findings(findings: list[dict]) -> int:
    return max(0, 100 - sum(WEIGHTS.get(finding.get("severity", "info"), 0) for finding in findings))


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    if score >= 50:
        return "E"
    return "F"


def dedupe_findings(findings: list[dict]) -> list[dict]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[dict] = []
    for finding in findings:
        key = (finding.get("id", ""), finding.get("url", ""), finding.get("tool", ""))
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def counts_by_severity(findings: list[dict]) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        severity = finding.get("severity", "info")
        if severity in counts:
            counts[severity] += 1
    return counts


def summarize(target: str, findings: list[dict], tools: dict[str, str] | None = None) -> dict:
    findings = dedupe_findings(findings)
    findings.sort(key=lambda finding: (_RANK.get(finding["severity"], 99), finding["id"], finding["url"]))
    score = score_findings(findings)
    return {
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "score": score,
        "grade": grade_for(score),
        "counts": counts_by_severity(findings),
        "tools": tools or {},
        "findings": findings,
    }
