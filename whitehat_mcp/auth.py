"""Per-principal authorization: map API tokens to named principals with their own scope policy.

`WHITEHAT_TOKENS` holds a JSON object mapping token -> principal configuration:

```json
{
  "secret-token-1": {
    "name": "alice",
    "targets": ["example.com"],
    "ips": ["203.0.113.0/24"],
    "allow_private": false,
    "allow_localhost": false,
    "tools": ["web_audit", "port_scan"],
    "expires_at": "2027-01-01T00:00:00Z",
    "revoked": false,
    "previous": ["old-token-still-valid-during-rotation"]
  }
}
```

Authentication rules:

* A token is only accepted when it is a string that matches a configured token (or one of its
  `previous` rotation tokens) and the entry is neither revoked nor expired.
* An explicitly empty or whitespace-only token is always rejected.
* When `WHITEHAT_TOKENS` is configured, calls without a token are rejected with the local principal
  only when `WHITEHAT_ALLOW_LOCAL` is set to a truthy value; otherwise authentication is required.
* When `WHITEHAT_TOKENS` is empty, the process runs in single-user local mode and the local
  principal uses the process-wide policy from the environment.
* `previous` must be a list of strings; a bare string is rejected instead of being iterated
  into single-character tokens. Tokens shorter than MIN_TOKEN_LENGTH are never accepted.
"""

from __future__ import annotations

import hmac
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone


from .policy import ScopePolicy

TRUTHY = {"1", "true", "yes", "on"}
MIN_TOKEN_LENGTH = 6


class TokenConfigError(PermissionError):
    """Raised when the WHITEHAT_TOKENS configuration is malformed."""


@dataclass(frozen=True)
class Principal:
    name: str
    policy: ScopePolicy
    tools: tuple[str, ...] = ()
    quotas: dict = field(default_factory=dict)
    is_admin: bool = False

    def allows_tool(self, tool_name: str) -> bool:
        if not self.tools:
            return True
        return "*" in self.tools or tool_name in self.tools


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


def _as_tools(value) -> tuple[str, ...]:
    if isinstance(value, str):
        value = value.split(",")
    return tuple(str(item).strip() for item in (value or []) if str(item).strip())


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise PermissionError(f"invalid token expiry configuration: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _secret_matches(candidate: str, token: str) -> bool:
    return hmac.compare_digest(candidate.encode("utf-8"), token.encode("utf-8"))


def _previous_tokens(entry: dict) -> tuple[str, ...]:
    previous = entry.get("previous")
    if previous is None:
        return ()
    if not isinstance(previous, (list, tuple)):
        raise TokenConfigError("invalid token configuration: 'previous' must be a list of strings")
    tokens: list[str] = []
    for item in previous:
        if not isinstance(item, str):
            raise TokenConfigError("invalid token configuration: 'previous' entries must be strings")
        tokens.append(item)
    return tuple(tokens)


def _entry_secrets(candidate: str, entry: dict) -> tuple[str, ...]:
    secrets = [candidate, *_previous_tokens(entry)]
    for secret in secrets:
        if not isinstance(secret, str) or len(secret.strip()) < MIN_TOKEN_LENGTH:
            raise TokenConfigError(
                f"invalid token configuration: tokens must be at least {MIN_TOKEN_LENGTH} characters"
            )
    return tuple(secrets)


def _find_entry(token: str) -> dict | None:
    tokens = _load_tokens()
    matched: dict | None = None
    for candidate, entry in tokens.items():
        if not isinstance(entry, dict):
            continue
        try:
            secrets = _entry_secrets(candidate, entry)
        except TokenConfigError:
            continue
        for secret in secrets:
            if _secret_matches(secret, token):
                matched = entry
    return matched


def resolve_principal(token: str | None = None) -> Principal:
    """Resolve a token to a principal.

    An explicitly empty token is never treated as the local principal, and when tokens are
    configured a missing token is rejected unless WHITEHAT_ALLOW_LOCAL is enabled.
    """
    if token is not None:
        if not isinstance(token, str) or not token.strip():
            raise PermissionError("invalid principal token: token is empty")
    tokens = _load_tokens()
    if token is None:
        allow_local = os.environ.get("WHITEHAT_ALLOW_LOCAL", "").strip().lower() in TRUTHY
        if tokens and not allow_local:
            raise PermissionError(
                "authentication required: WHITEHAT_TOKENS is configured; pass a valid principal token"
            )
        name = os.environ.get("WHITEHAT_PRINCIPAL", "local")
        return Principal(name=name, policy=ScopePolicy.from_env(), is_admin=True)
    entry = _find_entry(token)
    if entry is None:
        raise PermissionError("unknown principal token")
    if entry.get("revoked"):
        raise PermissionError("principal token has been revoked")
    expires_at = _parse_time(entry.get("expires_at"))
    if expires_at is not None and datetime.now(timezone.utc) >= expires_at:
        raise PermissionError("principal token has expired")
    policy = ScopePolicy(
        allowed=_as_list(entry.get("targets", entry.get("allowed_targets", []))),
        allowed_ips=_as_list(entry.get("ips", entry.get("allowed_ips", []))),
        allow_private=bool(entry.get("allow_private", False)),
        allow_localhost=bool(entry.get("allow_localhost", False)),
    )
    return Principal(
        name=str(entry.get("name") or "principal"),
        policy=policy,
        tools=_as_tools(entry.get("tools")),
        quotas=dict(entry.get("quotas") or {}),
        is_admin=entry.get("admin") is True,
    )


def authorize_tool(token: str | None, tool_name: str) -> None:
    """Raise PermissionError when the token's principal is not allowed to call this tool."""
    if not tool_name:
        return
    principal = resolve_principal(token)
    if not principal.allows_tool(tool_name):
        raise PermissionError(f"principal {principal.name} is not allowed to use tool {tool_name}")


def rotate_token(tokens: dict, old_token: str, new_token: str) -> dict:
    """Return a token mapping where new_token becomes primary and old_token stays valid as 'previous'."""
    updated = {key: (dict(value) if isinstance(value, dict) else value) for key, value in tokens.items()}
    entry = updated.get(old_token)
    if not isinstance(entry, dict):
        raise KeyError("old token not found in token mapping")
    previous = list(entry.get("previous") or [])
    if old_token not in previous:
        previous.append(old_token)
    entry["previous"] = previous
    updated[new_token] = entry
    updated.pop(old_token, None)
    return updated
