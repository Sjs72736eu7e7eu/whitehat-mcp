"""Approved-directory validation for reading wordlists and writing reports."""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_WORDLIST_DIRS = "/usr/share/wordlists,/usr/share/seclists,~/.config/whitehat-mcp/wordlists"
DEFAULT_REPORT_DIRS = "~/.config/whitehat-mcp/reports"


class FileSecurityError(ValueError):
    """Raised when a path is outside the approved directories or is unsafe."""


def _allowed_dirs(env_name: str, default: str) -> list[Path]:
    raw = os.environ.get(env_name, "").strip() or default
    return [Path(item).expanduser().resolve() for item in raw.split(",") if item.strip()]


def _within(path: Path, allowed: list[Path]) -> bool:
    return any(path == directory or directory in path.parents for directory in allowed)


def validate_read_file(path: str, env_name: str = "WHITEHAT_ALLOWED_WORDLIST_DIRS", default: str = DEFAULT_WORDLIST_DIRS) -> Path:
    """Return the canonical path of a readable file inside the approved directories."""
    candidate = Path(path).expanduser()
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise FileSecurityError(f"file not found: {path}") from exc
    if not resolved.is_file():
        raise FileSecurityError(f"not a regular file: {path}")
    allowed = _allowed_dirs(env_name, default)
    if not _within(resolved, allowed):
        raise FileSecurityError(f"path is outside the approved directories: {path}")
    return resolved


def validate_write_path(path: str, env_name: str = "WHITEHAT_ALLOWED_REPORT_DIRS", default: str = DEFAULT_REPORT_DIRS) -> Path:
    """Return a canonical writable path inside the approved directories, refusing symlinks."""
    candidate = Path(path).expanduser()
    if candidate.is_symlink():
        raise FileSecurityError(f"refusing to write through a symbolic link: {path}")
    resolved = candidate.resolve(strict=False)
    allowed = _allowed_dirs(env_name, default)
    if not _within(resolved, allowed):
        raise FileSecurityError(f"path is outside the approved report directories: {path}")
    if resolved.exists() and resolved.is_symlink():
        raise FileSecurityError(f"refusing to overwrite a symbolic link: {path}")
    return resolved
