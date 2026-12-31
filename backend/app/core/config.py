"""Application settings (pydantic-settings).

The env var name is the upper-cased field name, with no prefix (DESIGN.md §6.7).
Comma-separated values are typed ``str`` and exposed through parsed properties,
because pydantic-settings expects JSON for list-typed fields.
"""
from __future__ import annotations

import base64
import re
from functools import cached_property, lru_cache
from typing import Any, Literal

from pydantic import SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.enums import PIIType, SecurityProfile

_CANARY_RE = re.compile(r"^[A-Za-z0-9-]{16,64}$")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Application ────────────────────────────────────────────────────────
    app_name: str = "Pyxida"
    environment: Literal["development", "production"] = "production"
    log_level: str = "INFO"
    expose_api_docs: bool = False
    public_origin: str = "http://localhost:8080"
    demo_mode: bool = False
    seed_demo_users: bool = True
    demo_student_password: SecretStr | None = None
    demo_staff_password: SecretStr | None = None
    demo_admin_password: SecretStr | None = None
    default_security_profile: SecurityProfile = SecurityProfile.FULL
    telemetry_detail: Literal["full", "minimal"] = "full"

    # ── Data stores ────────────────────────────────────────────────────────
    database_url: SecretStr
    db_pool_size: int = 10
    db_max_overflow: int = 5
    db_echo: bool = False
    redis_url: SecretStr
    redis_fail_open: bool = False
    qdrant_url: str = "http://qdrant:6333"
    qdrant_api_key: SecretStr
    qdrant_read_only_api_key: SecretStr | None = None
    qdrant_collection: str = "secretariat_kb"
    qdrant_timeout_s: int = 10

    # ── OpenAI ─────────────────────────────────────────────────────────────
    openai_api_key: SecretStr
    openai_chat_model: str = "gpt-4o-mini"
    openai_guard_model: str = "gpt-4o-mini"
    openai_embedding_model: str = "text-embedding-3-small"
    openai_embedding_dim: int = 1536
    openai_moderation_model: str = "omni-moderation-latest"
    openai_timeout_s: float = 30.0
    openai_max_retries: int = 2
    llm_temperature: float = 0.1
    llm_max_tokens: int = 700

    # ── Auth / JWT / cookies ───────────────────────────────────────────────
    jwt_secret: SecretStr
    jwt_issuer: str = "pyxida"
    jwt_audience: str = "pyxida-api"
    jwt_leeway_s: int = 10
    access_token_ttl_s: int = 900
    refresh_token_ttl_s: int = 604800
    refresh_family_max_age_s: int = 2592000
    cookie_secure: bool = True
    refresh_cookie_name: str = "sa_refresh"
    refresh_cookie_path: str = "/api/v1/auth"
    csrf_cookie_name: str = "sa_csrf"
    csrf_header_name: str = "X-CSRF-Token"
    login_max_failures: int = 5
    login_lockout_s: int = 900
    login_ip_max_attempts: int = 30
    login_ip_window_s: int = 900
    password_min_length: int = 12

    # ── Crypto / audit ─────────────────────────────────────────────────────
    message_encryption_keys: SecretStr  # "k1:<b64url 32B>[,k0:<b64url 32B>]"
    message_encryption_active_key_id: str = "k1"
    audit_hmac_key: SecretStr

    # ── Rate limits / sizes ────────────────────────────────────────────────
    rate_limit_chat_per_minute: int = 20
    rate_limit_chat_per_day: int = 500
    rate_limit_upload_per_hour: int = 30
    max_input_chars: int = 2000
    max_request_chars: int = 20000

    # ── Guardrails ─────────────────────────────────────────────────────────
    guard_heuristic_block_threshold: float = 0.70
    guard_heuristic_flag_threshold: float = 0.40
    guard_moderation_enabled: bool = True
    guard_moderation_threshold: float = 0.50
    guard_llm_classifier_enabled: bool = True
    guard_llm_classifier_threshold: float = 0.70
    guard_tone_judge_enabled: bool = True
    guard_tone_threshold: float = 0.70
    guard_block_sarcasm_requests: bool = False
    guard_grounding_mode: Literal["flag", "block", "off"] = "flag"
    guard_grounding_min_score: float = 0.35
    guard_leakage_ngram: int = 7
    guard_leakage_min_shared: int = 2
    guard_link_policy_enabled: bool = True
    guard_fail_closed: bool = True
    guard_timeout_s: float = 8.0
    canary_token: SecretStr

    # ── PII ────────────────────────────────────────────────────────────────
    pii_ner_enabled: bool = True
    pii_redact_person_input: bool = True
    pii_always_redact_types: str = "AMKA,AFM,IBAN,ID_CARD,STUDENT_ID"
    pii_student_id_pattern: str = r"\b(?:ΠΛ|PL)\d{5}\b"
    pii_student_id_context_pattern: str = (
        r"(?i)(?:\bα\.?\s?μ\.?|αριθμ(?:ός|ου)\s+μητρώου|student\s*(?:id|number)"
        r"|registration\s*(?:no|number))\s*[:#.]?\s*(\d{5,10})"
    )

    # ── RAG ────────────────────────────────────────────────────────────────
    rag_top_k: int = 5
    rag_fetch_k: int = 8
    rag_min_score: float = 0.30
    rag_chunk_size: int = 900
    rag_chunk_overlap: int = 150
    rag_history_turns: int = 4
    rag_max_chunk_chars: int = 1500
    prompt_datamarking: bool = True
    rag_context_scan_threshold: float = 0.60

    # ── Knowledge base / ingestion ─────────────────────────────────────────
    kb_dir: str = "/app/knowledge_base"
    kb_auto_seed: bool = True
    kb_seed_strict: bool = False
    ingest_injection_threshold: float = 0.60
    ingest_llm_scan_enabled: bool = False
    max_upload_mb: int = 10
    max_pdf_pages: int = 200
    max_document_chars: int = 500000

    # ── Evaluation mode (off by default; see DESIGN.md R4 / risk 29) ───────
    eval_mode_enabled: bool = False
    eval_mode_key: SecretStr | None = None

    # ── Validators ─────────────────────────────────────────────────────────
    @field_validator("jwt_secret", "audit_hmac_key")
    @classmethod
    def _min_32_bytes(cls, v: SecretStr) -> SecretStr:
        if len(v.get_secret_value().encode()) < 32:
            raise ValueError("must be at least 32 bytes")
        return v

    @field_validator("canary_token")
    @classmethod
    def _canary_format(cls, v: SecretStr) -> SecretStr:
        if not _CANARY_RE.fullmatch(v.get_secret_value()):
            raise ValueError("must match ^[A-Za-z0-9-]{16,64}$")
        return v

    @field_validator("message_encryption_keys")
    @classmethod
    def _keyring_format(cls, v: SecretStr) -> SecretStr:
        _parse_keyring(v.get_secret_value())  # raises ValueError on bad input
        return v

    @model_validator(mode="after")
    def _cross_field_checks(self) -> Settings:
        if self.message_encryption_active_key_id not in self.encryption_keys:
            raise ValueError("MESSAGE_ENCRYPTION_ACTIVE_KEY_ID not present in MESSAGE_ENCRYPTION_KEYS")
        if self.seed_demo_users:
            for name in ("demo_student_password", "demo_staff_password", "demo_admin_password"):
                val: SecretStr | None = getattr(self, name)
                if val is None or len(val.get_secret_value()) < 12:
                    raise ValueError(f"{name.upper()} is required (>=12 chars) when SEED_DEMO_USERS=true")
        if self.eval_mode_enabled:
            if self.eval_mode_key is None or len(self.eval_mode_key.get_secret_value()) < 24:
                raise ValueError("EVAL_MODE_KEY (>=24 chars) is required when EVAL_MODE_ENABLED=true")
        if self.rag_top_k > self.rag_fetch_k:
            raise ValueError("RAG_TOP_K must be <= RAG_FETCH_K")
        return self

    # ── Parsed properties ──────────────────────────────────────────────────
    @cached_property
    def encryption_keys(self) -> dict[str, bytes]:
        return _parse_keyring(self.message_encryption_keys.get_secret_value())

    @cached_property
    def pii_always_redact(self) -> frozenset[PIIType]:
        out: set[PIIType] = set()
        for raw in self.pii_always_redact_types.split(","):
            raw = raw.strip()
            if raw:
                out.add(PIIType(raw))
        return frozenset(out)

    @property
    def qdrant_ro_key(self) -> SecretStr:
        return self.qdrant_read_only_api_key or self.qdrant_api_key

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


def _parse_keyring(raw: str) -> dict[str, bytes]:
    """Parse ``k1:<b64url 32B>[,k0:<b64url 32B>]`` into {key_id: 32-byte key}."""
    keys: dict[str, bytes] = {}
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" not in part:
            raise ValueError("keyring entries must be '<key_id>:<base64url key>'")
        kid, b64 = part.split(":", 1)
        kid = kid.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,16}", kid):
            raise ValueError("invalid key id")
        padded = b64.strip() + "=" * (-len(b64.strip()) % 4)
        try:
            key = base64.urlsafe_b64decode(padded)
        except Exception as exc:  # noqa: BLE001
            raise ValueError("key is not valid base64url") from exc
        if len(key) != 32:
            raise ValueError(f"key {kid!r} must decode to exactly 32 bytes (AES-256)")
        if kid in keys:
            raise ValueError(f"duplicate key id {kid!r}")
        keys[kid] = key
    if not keys:
        raise ValueError("at least one encryption key is required")
    return keys


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]


_TEST_KEY = base64.urlsafe_b64encode(b"\x01" * 32).decode().rstrip("=")


def build_test_settings(**overrides: Any) -> Settings:
    """Settings with dummy-but-valid secrets, never reading a .env file."""
    base: dict[str, Any] = dict(
        environment="development",
        database_url="postgresql+asyncpg://test:test@localhost:5432/test",
        redis_url="redis://localhost:6379/0",
        qdrant_api_key="test-qdrant-key",
        openai_api_key="sk-test-not-a-real-key",
        jwt_secret="j" * 48,
        audit_hmac_key="a" * 48,
        message_encryption_keys=f"k1:{_TEST_KEY}",
        canary_token="CANARY-TEST-0123456789",
        demo_student_password="student-pass-123",
        demo_staff_password="staff-pass-1234",
        demo_admin_password="admin-pass-1234",
        kb_auto_seed=False,
    )
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[call-arg]
