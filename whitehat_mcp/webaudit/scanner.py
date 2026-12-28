from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from . import __version__
from .checks import ALL_CHECKS
from .checks.base import ScanContext
from .fetch import UrlValidator, fetch
from .model import Finding, Severity, counts_by_severity, grade_for, score_findings, sort_findings


@dataclass
class ScanResult:
    target: str
    final_url: str
    status: int
    scanned_at: str
    elapsed_ms: float
    findings: list[Finding]
    score: int
    grade: str

    def counts(self) -> dict[str, int]:
        return counts_by_severity(self.findings)

    def to_dict(self) -> dict:
        return {
            "tool": "weblens",
            "version": __version__,
            "target": self.target,
            "final_url": self.final_url,
            "status": self.status,
            "scanned_at": self.scanned_at,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "score": self.score,
            "grade": self.grade,
            "counts": self.counts(),
            "findings": [finding.to_dict() for finding in self.findings],
        }


def available_checks() -> list[str]:
    return sorted(ALL_CHECKS)


def scan(
    target: str,
    checks: list[str] | None = None,
    timeout: float = 10.0,
    workers: int = 8,
    url_validator: UrlValidator | None = None,
) -> ScanResult:
    names = list(checks) if checks else available_checks()
    unknown = [name for name in names if name not in ALL_CHECKS]
    if unknown:
        raise ValueError(f"unknown checks: {', '.join(unknown)}")

    started = datetime.now(timezone.utc)
    response = fetch(target, timeout=timeout, validator=url_validator)
    if not response.ok:
        raise RuntimeError(f"could not reach {target}: {response.error}")

    ctx = ScanContext(
        target=target,
        response=response,
        timeout=timeout,
        workers=workers,
        url_validator=url_validator,
    )
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for name in names:
        try:
            produced = ALL_CHECKS[name](ctx)
        except Exception as exc:
            produced = [
                Finding(
                    id=f"{name}-check-error",
                    title=f"Check '{name}' failed to run",
                    severity=Severity.INFO,
                    description="The check raised an error while running, so its results may be incomplete.",
                    evidence=f"{type(exc).__name__}: {exc}",
                    url=target,
                    check=name,
                )
            ]
        for finding in produced:
            key = (finding.id, finding.url)
            if key in seen:
                continue
            seen.add(key)
            findings.append(finding)

    findings = sort_findings(findings)
    score = score_findings(findings)
    elapsed_ms = (datetime.now(timezone.utc) - started).total_seconds() * 1000
    scanned_at = started.isoformat(timespec="seconds").replace("+00:00", "Z")

    return ScanResult(
        target=target,
        final_url=response.url,
        status=response.status,
        scanned_at=scanned_at,
        elapsed_ms=elapsed_ms,
        findings=findings,
        score=score,
        grade=grade_for(score),
    )
