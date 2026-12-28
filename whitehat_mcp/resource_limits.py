"""Resource isolation: rlimits for subprocesses, cgroup v2 detection and output limits."""

from __future__ import annotations

import os
import resource
from pathlib import Path

DEFAULT_MAX_OUTPUT = 2_000_000
CGROUP_ROOT = Path("/sys/fs/cgroup")


def _int_env(name: str) -> int | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def limits_from_env() -> dict:
    return {
        "memory_mb": _int_env("WHITEHAT_MEMORY_LIMIT_MB"),
        "cpu_seconds": _int_env("WHITEHAT_CPU_LIMIT_SEC"),
        "nofile": _int_env("WHITEHAT_NOFILE_LIMIT"),
        "nproc": _int_env("WHITEHAT_NPROC_LIMIT"),
        "max_output_chars": _int_env("WHITEHAT_MAX_OUTPUT_CHARS") or DEFAULT_MAX_OUTPUT,
    }


def apply_limits_preexec(limits: dict | None = None):
    """Return a preexec_fn applying rlimits to a child process, or None when no limit is configured."""
    limits = limits if limits is not None else limits_from_env()
    if not any(limits.get(key) for key in ("memory_mb", "cpu_seconds", "nofile", "nproc")):
        return None

    def _apply() -> None:
        if limits.get("cpu_seconds"):
            resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu_seconds"], limits["cpu_seconds"]))
        if limits.get("memory_mb"):
            value = limits["memory_mb"] * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (value, value))
        if limits.get("nofile"):
            resource.setrlimit(resource.RLIMIT_NOFILE, (limits["nofile"], limits["nofile"]))
        if limits.get("nproc"):
            resource.setrlimit(resource.RLIMIT_NPROC, (limits["nproc"], limits["nproc"]))

    return _apply


def truncate_output(text: str, max_chars: int | None = None) -> str:
    limit = max_chars or limits_from_env()["max_output_chars"]
    if len(text) <= limit:
        return text
    return text[:limit] + "\n[whitehat-mcp: output truncated]"


def cgroup_status() -> dict:
    unified = (CGROUP_ROOT / "cgroup.controllers").exists()
    return {
        "cgroup_v2": unified,
        "cgroup_writable": bool(unified and os.access(CGROUP_ROOT, os.W_OK)),
    }


def isolation_status() -> dict:
    limits = limits_from_env()
    return {
        "rlimits": {key: value for key, value in limits.items() if key != "max_output_chars"},
        "max_output_chars": limits["max_output_chars"],
        "cgroups": cgroup_status(),
        "note": "rlimits are enforced per subprocess; cgroups are reported only when the host delegates them",
    }
