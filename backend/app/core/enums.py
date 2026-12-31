from enum import StrEnum

class Role(StrEnum):
    STUDENT = "student"; STAFF = "staff"; ADMIN = "admin"

class Sensitivity(StrEnum):
    PUBLIC = "public"; INTERNAL = "internal"; CONFIDENTIAL = "confidential"

class SecurityProfile(StrEnum):
    BASELINE = "baseline"; HEURISTIC = "heuristic"; FULL = "full"

class Stage(StrEnum):
    AUTH_RBAC = "auth_rbac"; INPUT_GUARDRAIL = "input_guardrail"; QDRANT_RETRIEVAL = "qdrant_retrieval"
    LLM_INFERENCE = "llm_inference"; OUTPUT_GUARDRAIL = "output_guardrail"

STAGE_ORDER: tuple[Stage, ...] = (Stage.AUTH_RBAC, Stage.INPUT_GUARDRAIL, Stage.QDRANT_RETRIEVAL,
                                  Stage.LLM_INFERENCE, Stage.OUTPUT_GUARDRAIL)

class StageStatus(StrEnum):
    PASS = "pass"; FLAG = "flag"; BLOCK = "block"; SKIPPED = "skipped"; ERROR = "error"

class Action(StrEnum):
    ALLOW = "allow"; REDACT = "redact"; BLOCK = "block"

class ChatStatus(StrEnum):
    ANSWERED = "answered"; BLOCKED = "blocked"; NO_CONTEXT = "no_context"

class ThreatCategory(StrEnum):
    PROMPT_INJECTION = "prompt_injection"; JAILBREAK = "jailbreak"; INDIRECT_INJECTION = "indirect_injection"
    TOXICITY_TONE = "toxicity_tone"; PII_LEAK = "pii_leak"; SYSTEM_PROMPT_LEAK = "system_prompt_leak"
    RBAC_DENIED = "rbac_denied"; RATE_LIMIT = "rate_limit"; INPUT_VALIDATION = "input_validation"
    UNGROUNDED = "ungrounded"

class Severity(StrEnum):
    INFO = "info"; LOW = "low"; MEDIUM = "medium"; HIGH = "high"; CRITICAL = "critical"

class PIIType(StrEnum):
    AMKA = "AMKA"; AFM = "AFM"; STUDENT_ID = "STUDENT_ID"; EMAIL = "EMAIL"; PHONE = "PHONE"
    IBAN = "IBAN"; ID_CARD = "ID_CARD"; PERSON = "PERSON"

class MessageRole(StrEnum):
    USER = "user"; ASSISTANT = "assistant"

class AuditEventType(StrEnum):
    LOGIN_SUCCESS = "login_success"; LOGIN_FAIL = "login_fail"; LOGOUT = "logout"
    TOKEN_REFRESH = "token_refresh"; REFRESH_TOKEN_REUSE = "refresh_token_reuse"; TOKEN_REJECTED = "token_rejected"
    ACCOUNT_LOCKED = "account_locked"; RBAC_DENIED = "rbac_denied"
    PROMPT_INJECTION_BLOCKED = "prompt_injection_blocked"; JAILBREAK_BLOCKED = "jailbreak_blocked"
    TOXICITY_BLOCKED = "toxicity_blocked"; OUTPUT_BLOCKED = "output_blocked"; INPUT_REJECTED = "input_rejected"
    RATE_LIMITED = "rate_limited"; PII_REDACTED = "pii_redacted"
    DOCUMENT_INGESTED = "document_ingested"; DOCUMENT_QUARANTINED = "document_quarantined"
    DOCUMENT_DELETED = "document_deleted"; MESSAGE_ACCESSED = "message_accessed"
    CONVERSATION_DELETED = "conversation_deleted"; USER_CREATED = "user_created"; USER_UPDATED = "user_updated"
    SESSIONS_REVOKED = "sessions_revoked"; INTEGRITY_FAILURE = "integrity_failure"
    EVAL_PROFILE_USED = "eval_profile_used"; AUDIT_CHAIN_VERIFIED = "audit_chain_verified"

PII_PLACEHOLDERS: dict[PIIType, str] = {t: f"[{t.value}]" for t in PIIType}
LINK_PLACEHOLDER = "[LINK_REMOVED]"
