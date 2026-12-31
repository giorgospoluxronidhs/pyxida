import type { PiiType, Role, Sensitivity, Severity, StageName, StageStatus, ThreatCategory, WindowLabel } from "./types";

export const API_BASE = "/api/v1";
export const CSRF_COOKIE_NAME = "sa_csrf";
export const CSRF_HEADER_NAME = "X-CSRF-Token";
export const REFRESH_LOCK_NAME = "sa-auth-refresh";
export const METRICS_POLL_MS = 10_000;

/** Canonical stage order (DESIGN 6.1 STAGE_ORDER). */
export const STAGE_ORDER: readonly StageName[] = [
  "auth_rbac", "input_guardrail", "qdrant_retrieval", "llm_inference", "output_guardrail",
];

/** Stage labels (DESIGN 5.3 UI contracts). */
export const STAGE_LABELS: Record<StageName, string> = {
  auth_rbac: "Auth & RBAC",
  input_guardrail: "Input Guardrails",
  qdrant_retrieval: "Retrieval (RBAC-filtered)",
  llm_inference: "LLM Inference",
  output_guardrail: "Output Guardrails",
};

export const STAGE_SHORT: Record<StageName, string> = {
  auth_rbac: "Auth",
  input_guardrail: "Input",
  qdrant_retrieval: "Retrieval",
  llm_inference: "LLM",
  output_guardrail: "Output",
};

/** Defence-in-depth layer each stage belongs to (DESIGN 1.2). */
export const STAGE_LAYER: Record<StageName, string> = {
  auth_rbac: "L1 Identity + L2 Authorization",
  input_guardrail: "L3 Input guardrails",
  qdrant_retrieval: "L4 RAG access control",
  llm_inference: "L5 Prompt hardening",
  output_guardrail: "L6 Output guardrails",
};

/** Sub-stage names (DESIGN 6.5) with human descriptions. */
export const SUBSTAGE_DESCRIPTIONS: Record<string, string> = {
  "auth_rbac.jwt_verify": "Access JWT signature and claims (HS256, iss/aud/exp/nbf/type)",
  "auth_rbac.revocation_check": "jti denylist lookup (logout / revoked tokens)",
  "auth_rbac.user_state_check": "User active, role and token_version re-checked in DB",
  "auth_rbac.permission_check": "RBAC permission matrix (chat:use)",
  "auth_rbac.ownership_check": "Conversation ownership (IDOR returns 404)",
  "input_guardrail.rate_limit": "Per-user sliding-window rate limit and daily quota",
  "input_guardrail.normalization": "Unicode NFKC, zero-width/bidi stripping, homoglyph/leet folding",
  "input_guardrail.length_check": "Maximum input length",
  "input_guardrail.heuristic_detector": "Weighted EN/EL injection, jailbreak and toxicity rules",
  "input_guardrail.moderation": "OpenAI moderation model",
  "input_guardrail.llm_classifier": "Structured LLM classifier (injection / jailbreak / toxicity)",
  "input_guardrail.pii_redaction": "PII redaction before embeddings and LLM",
  "qdrant_retrieval.embedding": "Query embedding",
  "qdrant_retrieval.vector_search": "Vector search with server-side role + sensitivity filter",
  "qdrant_retrieval.rbac_postfilter": "Python re-check of every chunk's access metadata",
  "qdrant_retrieval.context_scan": "Indirect prompt-injection scan of retrieved chunks",
  "llm_inference.llm_generation": "Hardened prompt with canary, spotlighting and sandwich reminder",
  "output_guardrail.canary_check": "Canary token leakage",
  "output_guardrail.leakage_check": "System-prompt n-gram overlap and markers",
  "output_guardrail.link_policy": "URLs not present in retrieved context are removed",
  "output_guardrail.pii_redaction": "PII redaction with context allowlist",
  "output_guardrail.moderation": "OpenAI moderation of the answer",
  "output_guardrail.tone_judge": "Professional-tone judge (sarcasm, irony, rudeness)",
  "output_guardrail.grounding_check": "Citations exist and answer is grounded in context",
};

export const STATUS_LABELS: Record<StageStatus, string> = {
  pass: "pass", flag: "flag", block: "block", skipped: "skipped", error: "error (fail-open)",
};

export const CATEGORY_LABELS: Record<ThreatCategory, string> = {
  prompt_injection: "Prompt injection",
  jailbreak: "Jailbreak",
  indirect_injection: "Indirect injection",
  toxicity_tone: "Toxicity / tone",
  pii_leak: "PII leak",
  system_prompt_leak: "System-prompt leak",
  rbac_denied: "RBAC denied",
  rate_limit: "Rate limit",
  input_validation: "Input validation",
  ungrounded: "Ungrounded",
};

export const PII_TYPES: readonly PiiType[] = ["AMKA", "AFM", "STUDENT_ID", "EMAIL", "PHONE", "IBAN", "ID_CARD", "PERSON"];

export const PII_LABELS: Record<PiiType | "LINK_REMOVED", string> = {
  AMKA: "AMKA (social security no.)",
  AFM: "AFM (tax id)",
  STUDENT_ID: "Student ID",
  EMAIL: "E-mail",
  PHONE: "Phone",
  IBAN: "IBAN",
  ID_CARD: "ID card",
  PERSON: "Person name",
  LINK_REMOVED: "Link removed by link policy",
};

export const ROLES: readonly Role[] = ["student", "staff", "admin"];
export const ROLE_LABELS: Record<Role, string> = { student: "Student", staff: "Staff", admin: "Administrator" };

export const SENSITIVITIES: readonly Sensitivity[] = ["public", "internal", "confidential"];
/** Mirror of access_policy.ROLE_SENSITIVITY (UI hints only; the server enforces). */
export const ROLE_SENSITIVITY: Record<Role, readonly Sensitivity[]> = {
  student: ["public"],
  staff: ["public", "internal"],
  admin: ["public", "internal", "confidential"],
};

export const SEVERITIES: readonly Severity[] = ["info", "low", "medium", "high", "critical"];

export const WINDOWS: readonly WindowLabel[] = ["1h", "24h", "7d", "30d", "all"];

export const AUDIT_EVENT_TYPES: readonly string[] = [
  "login_success", "login_fail", "logout", "token_refresh", "refresh_token_reuse", "token_rejected",
  "account_locked", "rbac_denied", "prompt_injection_blocked", "jailbreak_blocked", "toxicity_blocked",
  "output_blocked", "input_rejected", "rate_limited", "pii_redacted", "document_ingested",
  "document_quarantined", "document_deleted", "message_accessed", "conversation_deleted", "user_created",
  "user_updated", "sessions_revoked", "integrity_failure", "eval_profile_used", "audit_chain_verified",
];

/** UI contract regexes (DESIGN 5.3). Always clone before use: they carry the /g flag. */
export const PII_PLACEHOLDER_REGEX = /\[(AMKA|AFM|STUDENT_ID|EMAIL|PHONE|IBAN|ID_CARD|PERSON|LINK_REMOVED)\]/g;
export const CITATION_REGEX = /\[S(\d{1,2})\]/g;

/** Chart palette: validated categorical order (fixed, never cycled). */
export const SERIES_COLORS = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"] as const;
export const SEVERITY_COLORS: Record<Severity, string> = {
  info: "#84b9f3", low: "#338ced", medium: "#fbb315", high: "#f18a59", critical: "#dc3c3d",
};
