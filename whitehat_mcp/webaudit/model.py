from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _RANK[self]


_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

WEIGHTS = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 12,
    Severity.MEDIUM: 6,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

SEVERITY_ORDER = list(_RANK)


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: Severity
    description: str
    remediation: str = ""
    evidence: str = ""
    url: str = ""
    check: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        values = dict(data)
        values["severity"] = Severity(values["severity"])
        return cls(**values)


def score_findings(findings) -> int:
    penalty = sum(WEIGHTS[f.severity] for f in findings)
    return max(0, 100 - penalty)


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


def counts_by_severity(findings) -> dict[str, int]:
    counts = {severity.value: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def sort_findings(findings):
    return sorted(findings, key=lambda f: (f.severity.rank, f.id, f.url))
