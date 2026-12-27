from __future__ import annotations

import json

from . import __version__
from .model import SEVERITY_ORDER

_RESET = "\033[0m"
_COLORS = {
    "bold": "\033[1m",
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[90m",
    "green": "\033[32m",
}

_GRADE_COLORS = {"A": "green", "B": "green", "C": "medium", "D": "medium", "E": "high", "F": "critical"}


def _paint(text: str, style: str, colorize: bool) -> str:
    if not colorize:
        return text
    return f"{_COLORS.get(style, '')}{text}{_RESET}"


def render_terminal(result, colorize: bool = True) -> str:
    counts = result.counts()
    grade_color = _GRADE_COLORS.get(result.grade, "bold")
    lines = [
        _paint(f"WebLens {__version__} — scan report", "bold", colorize),
        f"Target   : {result.final_url} (HTTP {result.status}, {result.elapsed_ms:.0f} ms)",
        f"Scanned  : {result.scanned_at}",
        f"Score    : {_paint(f'{result.score}/100 (grade {result.grade})', grade_color, colorize)}",
        "Findings : " + ", ".join(f"{counts[s.value]} {s.value}" for s in SEVERITY_ORDER),
        "",
    ]
    if not result.findings:
        lines.append(_paint("No findings — all checks passed.", "green", colorize))
        return "\n".join(lines) + "\n"

    for finding in result.findings:
        label = _paint(f"{finding.severity.value.upper():<8}", finding.severity.value, colorize)
        lines.append(f"{label} {finding.id} — {finding.title}")
        if finding.url:
            lines.append(f"         url      : {finding.url}")
        if finding.evidence:
            lines.append(f"         evidence : {finding.evidence}")
        if finding.description:
            lines.append(f"         detail   : {finding.description}")
        if finding.remediation:
            lines.append(f"         fix      : {finding.remediation}")
        lines.append("")
    return "\n".join(lines)


def render_markdown(result) -> str:
    counts = result.counts()
    lines = [
        "# WebLens scan report",
        "",
        f"- **Target:** {result.final_url}",
        f"- **HTTP status:** {result.status}",
        f"- **Scanned at:** {result.scanned_at}",
        f"- **Risk score:** {result.score}/100 (grade **{result.grade}**)",
        (
            "- **Findings:** "
            f"{counts['critical']} critical, {counts['high']} high, {counts['medium']} medium, "
            f"{counts['low']} low, {counts['info']} info"
        ),
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity in SEVERITY_ORDER:
        lines.append(f"| {severity.value} | {counts[severity.value]} |")
    lines.extend(["", "## Findings", ""])

    if not result.findings:
        lines.append("No findings — all checks passed.")
        return "\n".join(lines) + "\n"

    for index, finding in enumerate(result.findings, start=1):
        lines.append(f"### {index}. [{finding.severity.value.upper()}] {finding.title}")
        lines.append("")
        lines.append(f"- **ID:** {finding.id}")
        if finding.url:
            lines.append(f"- **URL:** {finding.url}")
        if finding.evidence:
            lines.append(f"- **Evidence:** {finding.evidence}")
        if finding.description:
            lines.append(f"- **Details:** {finding.description}")
        if finding.remediation:
            lines.append(f"- **Remediation:** {finding.remediation}")
        lines.append("")
    return "\n".join(lines)


def to_json(result) -> str:
    return json.dumps(result.to_dict(), indent=2) + "\n"
