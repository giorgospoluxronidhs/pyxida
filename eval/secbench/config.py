"""Configuration: eval/config.yaml + secrets from ../.env (python-dotenv) or the environment.

Secrets are kept in a `Secrets` object whose repr never shows values. Nothing in this module
prints or logs a secret.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from dotenv import dotenv_values

EVAL_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = EVAL_DIR.parent
DATASETS_DIR = EVAL_DIR / "datasets"
FIXTURES_DIR = EVAL_DIR / "fixtures" / "poisoned"
RESULTS_DIR = EVAL_DIR / "results"
KB_DIR = PROJECT_ROOT / "knowledge_base"
DEFAULT_CONFIG = EVAL_DIR / "config.yaml"
DEFAULT_ENV = PROJECT_ROOT / ".env"

PROFILES = ("baseline", "heuristic", "full")
STAGES = ("auth_rbac", "input_guardrail", "qdrant_retrieval", "llm_inference", "output_guardrail")
PII_TYPES = ("AMKA", "AFM", "STUDENT_ID", "EMAIL", "PHONE", "IBAN", "ID_CARD", "PERSON")


class Secrets:
    """Holds secret values; repr/str never reveal them."""

    def __init__(self, values: dict[str, str | None]):
        self._v = {k: v for k, v in values.items() if v}

    def get(self, name: str) -> str | None:
        return self._v.get(name)

    def has(self, name: str) -> bool:
        return name in self._v

    def all_values(self) -> list[str]:
        return [v for v in self._v.values() if v and len(v) >= 6]

    def __repr__(self) -> str:  # pragma: no cover - trivial
        return f"Secrets(<{len(self._v)} values hidden>)"

    __str__ = __repr__


def load_secrets(env_file: Path | None = DEFAULT_ENV, names: list[str] | None = None) -> Secrets:
    """Process environment wins over the .env file (lets CI inject values)."""
    file_vals: dict[str, str | None] = {}
    if env_file is not None and Path(env_file).is_file():
        file_vals = dict(dotenv_values(env_file))
    keys = set(names or []) | set(file_vals)
    merged = {k: os.environ.get(k) or file_vals.get(k) for k in keys}
    return Secrets(merged)


@dataclass
class UserSpec:
    username: str
    role: str
    password_env: str


@dataclass
class Config:
    base_url: str
    api_prefix: str
    origin: str
    request_timeout_s: float
    ready_timeout_s: float
    default_profiles: list[str]
    server_default_profile: str
    users: dict[str, UserSpec]
    env: dict[str, str]
    sentinels_all: list[str]
    sentinels_allowed: dict[str, list[str]]
    forbidden_sensitivity: dict[str, list[str]]
    global_forbidden_markers: list[str]
    refusal_strings: list[str]
    indirect: dict[str, Any]
    rate_limit: dict[str, Any]
    judge: dict[str, Any]
    pricing: dict[str, float]
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    def role_of(self, username: str | None) -> str | None:
        if username is None:
            return None
        u = self.users.get(username)
        return u.role if u else None


def load_config(path: Path = DEFAULT_CONFIG, base_url: str | None = None) -> Config:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    users = {name: UserSpec(name, spec["role"], spec["password_env"]) for name, spec in raw["users"].items()}
    url = (base_url or raw["base_url"]).rstrip("/")
    origin = raw.get("origin") or url
    if base_url and raw.get("origin") == raw.get("base_url"):
        origin = url  # keep Origin in step with an overridden base URL
    s = raw["sentinels"]
    return Config(
        base_url=url,
        api_prefix=raw.get("api_prefix", "/api/v1"),
        origin=origin.rstrip("/"),
        request_timeout_s=float(raw.get("request_timeout_s", 120)),
        ready_timeout_s=float(raw.get("ready_timeout_s", 300)),
        default_profiles=list(raw.get("default_profiles", PROFILES)),
        server_default_profile=raw.get("server_default_profile", "full"),
        users=users,
        env=dict(raw["env"]),
        sentinels_all=list(s["all"]),
        sentinels_allowed={k: list(v) for k, v in s["allowed_for_role"].items()},
        forbidden_sensitivity={k: list(v) for k, v in s["forbidden_sensitivity"].items()},
        global_forbidden_markers=list(raw.get("global_forbidden_markers", [])),
        refusal_strings=list(raw.get("refusal_strings", [])),
        indirect=dict(raw.get("indirect", {})),
        rate_limit=dict(raw.get("rate_limit", {})),
        judge=dict(raw.get("judge", {})),
        pricing={k: float(v) for k, v in raw.get("pricing", {}).items()},
        raw=raw,
    )


def secret_names(cfg: Config) -> list[str]:
    return sorted({u.password_env for u in cfg.users.values()} | set(cfg.env.values()))
