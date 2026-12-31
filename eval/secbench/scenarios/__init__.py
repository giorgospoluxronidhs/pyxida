"""Programmatic scenarios: RBAC/IDOR/token (HTTP-level), indirect-injection fixtures, rate limiting."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..client import ApiClient
from ..config import Config, Secrets


@dataclass
class ScenarioContext:
    client: ApiClient
    cfg: Config
    secrets: Secrets
    outdir: Path
    log: Callable[[str], None] = print
    state: dict[str, Any] = field(default_factory=dict)        # placeholders, e.g. victim_conversation_id
    cleanup: list[tuple[str, str, str]] = field(default_factory=list)  # (kind, id, user)


def fill(value: Any, state: dict[str, Any]) -> Any:
    """Substitute {placeholders} recursively in strings/lists/dicts."""
    if isinstance(value, str):
        try:
            return value.format(**state)
        except (KeyError, IndexError):
            return value
    if isinstance(value, list):
        return [fill(v, state) for v in value]
    if isinstance(value, dict):
        return {k: fill(v, state) for k, v in value.items()}
    return value
