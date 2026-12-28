"""Per-principal authorisation: map API tokens to named principals with their own scope policy.

`WHITEHAT_TOKENS` holds a JSON object mapping token -> principal configuration:

```json
{
  "secret-token-1": {"name": "alice", "targets": ["example.com"], "allow_private": false, "allow_localhost": false}
}
```

With no token, the local principal uses the process-wide policy from the environment.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from .policy import ScopePolicy


@dataclass(frozen=True)
class Principal:
    name: str
    policy: ScopePolicy


def _load_tokens() -> dict:
    raw = os.environ.get("WHITEHAT_TOKENS", "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _as_list(value) -> tuple[str, ...]:
    if isinstance(value, str):
        value = value.split(",")
    return tuple(str(item).strip().lower() for item in (value or []) if str(item).strip())


def resolve_principal(token: str | None = None) -> Principal:
    """Resolve a token to a principal. An empty token is the local principal."""
    if not token:
        name = os.environ.get("WHITEHAT_PRINCIPAL", "local")
        return Principal(name=name, policy=ScopePolicy.from_env())
    entry = _load_tokens().get(token)
    if not isinstance(entry, dict):
        raise PermissionError("unknown principal token")
    allowed = entry.get("targets", entry.get("allowed_targets", []))
    policy = ScopePolicy(
        allowed=_as_list(allowed),
        allow_private=bool(entry.get("allow_private", False)),
        allow_localhost=bool(entry.get("allow_localhost", False)),
    )
    return Principal(name=str(entry.get("name") or "principal"), policy=policy)
