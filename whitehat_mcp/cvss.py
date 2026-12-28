"""CVSS v3.1 base score calculation with no external dependencies."""

from __future__ import annotations

import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def parse_vector(vector: str) -> dict[str, str]:
    if not vector.upper().startswith("CVSS:3.1/"):
        raise ValueError("only CVSS v3.1 vectors are supported")
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" not in part:
            raise ValueError(f"invalid metric: {part!r}")
        key, value = part.split(":", 1)
        metrics[key.upper()] = value.upper()
    return metrics


def base_score(vector: str) -> float:
    """Return the CVSS v3.1 base score for a vector string."""
    metrics = parse_vector(vector)
    try:
        scope_changed = metrics["S"] == "C"
        iss = 1 - (1 - CIA[metrics["C"]]) * (1 - CIA[metrics["I"]]) * (1 - CIA[metrics["A"]])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        privileges = (PR_CHANGED if scope_changed else PR_UNCHANGED)[metrics["PR"]]
        exploitability = 8.22 * AV[metrics["AV"]] * AC[metrics["AC"]] * privileges * UI[metrics["UI"]]
    except KeyError as exc:
        raise ValueError(f"missing or invalid metric: {exc}") from exc
    if impact <= 0:
        return 0.0
    if scope_changed:
        return math.ceil(min(1.08 * (impact + exploitability), 10) * 10) / 10
    return math.ceil(min(impact + exploitability, 10) * 10) / 10
