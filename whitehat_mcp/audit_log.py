"""Structured JSONL audit log for authorization and tool execution events."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path


def _path() -> Path:
    raw = os.environ.get("WHITEHAT_AUDIT_LOG", "").strip()
    if raw:
        return Path(raw).expanduser()
    scan_dir = Path(os.environ.get("WHITEHAT_SCAN_DIR", "~/.config/whitehat-mcp/scans")).expanduser()
    return scan_dir / "audit_log.jsonl"


def log_event(event: str, **fields) -> None:
    """Append one audit record. Never raises."""
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "event": event,
        **fields,
    }
    try:
        path = _path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, default=str) + "\n")
    except OSError:
        pass
