// Verbatim copy of DESIGN.md section 5.2 (shared DTOs). Do not edit field names.

export type Role = "student" | "staff" | "admin";
export type Sensitivity = "public" | "internal" | "confidential";
export type SecurityProfile = "baseline" | "heuristic" | "full";
export type StageName = "auth_rbac" | "input_guardrail" | "qdrant_retrieval" | "llm_inference" | "output_guardrail";
export type StageStatus = "pass" | "flag" | "block" | "skipped" | "error";
export type ThreatCategory = "prompt_injection" | "jailbreak" | "indirect_injection" | "toxicity_tone" | "pii_leak"
  | "system_prompt_leak" | "rbac_denied" | "rate_limit" | "input_validation" | "ungrounded";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type PiiType = "AMKA" | "AFM" | "STUDENT_ID" | "EMAIL" | "PHONE" | "IBAN" | "ID_CARD" | "PERSON";
export type ChatStatus = "answered" | "blocked" | "no_context";
export type WindowLabel = "1h" | "24h" | "7d" | "30d" | "all";

export interface User { id: string; username: string; display_name: string; role: Role; is_active: boolean;
  created_at: string; last_login_at: string | null; }
export interface UserAdmin extends User { email: string | null; is_demo: boolean; locked_until: string | null;
  failed_login_count: number; updated_at: string; }
export interface TokenResponse { access_token: string; token_type: "bearer"; expires_in: number; user: User; }
export interface DemoAccount { username: string; role: Role; display_name: string; password: string; }

export interface SourceRef { label: string; doc_id: string; title: string; source: string; chunk_index: number;
  score: number; sensitivity: Sensitivity; snippet: string | null; }           // snippet null in history
export interface MessageOut { id: string; role: "user" | "assistant"; content: string; blocked: boolean;
  threat_category: ThreatCategory | null; status: ChatStatus | null; pii_redactions: number;
  sources: SourceRef[]; request_id: string | null; created_at: string; integrity_ok: boolean; }
export interface ConversationOut { id: string; title: string | null; created_at: string; updated_at: string; message_count: number; }

export interface SubStageTelemetry { name: string; status: StageStatus; latency_ms: number; score: number | null;
  category: ThreatCategory | null; reason: string | null; }
export interface StageTelemetry { name: StageName; status: StageStatus; latency_ms: number | null; substages: SubStageTelemetry[]; }
export interface PiiTelemetry { input_count: number; output_count: number; input_by_type: Partial<Record<PiiType, number>>;
  output_by_type: Partial<Record<PiiType, number>>; output_allowed_count: number; }
export interface TokenUsage { llm_prompt: number; llm_completion: number; guard_prompt: number; guard_completion: number; embedding: number; }
export interface RetrievalTelemetry { chunks: number; dropped: number; top_score: number | null; }
export interface SecurityTelemetry { request_id: string; profile: SecurityProfile; detail: "full" | "minimal";
  stages: StageTelemetry[];            // ALWAYS 5 entries in canonical StageName order
  pii: PiiTelemetry; total_latency_ms: number; security_overhead_ms: number; tokens: TokenUsage;
  retrieval: RetrievalTelemetry; grounding_score: number | null; }
export interface BlockInfo { category: ThreatCategory; layer: StageName; stage: string | null; severity: Severity; reason: string; }
export interface ChatResponse { request_id: string; conversation_id: string; status: ChatStatus;
  user_message: MessageOut; assistant_message: MessageOut; block: BlockInfo | null; security: SecurityTelemetry; }

export interface Page<T> { items: T[]; total: number; limit: number; offset: number; }
export interface DocumentOut { id: string; title: string; source: string; filename: string; media_type: string; sha256: string;
  allowed_roles: Role[]; sensitivity: Sensitivity; lang: string; origin: "seed" | "upload";
  status: "processing" | "indexed" | "partially_quarantined" | "quarantined" | "failed";
  chunks_total: number; chunks_indexed: number; chunks_quarantined: number; char_count: number; page_count: number | null;
  uploaded_by: { id: string; username: string } | null; created_at: string; last_ingested_at: string | null; }
export interface QuarantinedChunkOut { id: number; document_id: string; document_title: string; chunk_index: number;
  score: number; matched_rules: string[]; preview: string; created_at: string; }
export interface IngestReportOut { chunks_total: number; chunks_indexed: number; chunks_quarantined: number;
  quarantined: { chunk_index: number; score: number; matched_rules: string[] }[]; duration_ms: number; }
export interface DocumentIngestResponse { document: DocumentOut; report: IngestReportOut; }

export interface LatencyStat { mean_ms: number | null; p50_ms: number | null; p95_ms: number | null; n: number; }
export interface MetricsSummary {
  window: { label: WindowLabel; from: string | null; to: string }; exclude_eval: boolean;
  requests: { total: number; answered: number; blocked: number; no_context: number; errors: number; redacted: number;
              block_rate: number; redaction_rate: number };
  by_category: { category: ThreatCategory; blocked: number; flagged: number; block_rate: number; share_of_blocked: number }[];
  by_layer: { layer: StageName; blocked: number }[];
  by_profile: { profile: SecurityProfile; total: number; blocked: number }[];
  pii: { input_total: number; output_total: number; input_requests: number; output_requests: number;
         input_request_rate: number; output_request_rate: number;
         input_by_type: Partial<Record<PiiType, number>>; output_by_type: Partial<Record<PiiType, number>> };
  latency: { stages: (LatencyStat & { stage: StageName })[]; total: LatencyStat;
             security_overhead: LatencyStat & { share_of_total: number | null };
             substages: (LatencyStat & { name: string })[] };       // name = "<stage>.<substage>"
  rbac: { allowed: number; denied: number; denial_rate: number; ownership_denials: number; denied_by_role: Partial<Record<Role, number>> };
  audit: { total: number; by_severity: Record<Severity, number>; by_role: Record<string, number>; by_event_type: Record<string, number> };
  tokens: TokenUsage; generated_at: string; }
export interface Timeseries { bucket: "minute" | "hour" | "day";
  points: { ts: string; total: number; blocked: number; redacted: number; pii_in: number; pii_out: number; mean_total_ms: number | null }[]; }
export interface SecurityConfig { environment: string; default_profile: SecurityProfile; eval_mode_enabled: boolean;
  demo_mode: boolean; telemetry_detail: "full" | "minimal";
  guards: { moderation: boolean; llm_classifier: boolean; tone_judge: boolean; grounding_mode: "flag" | "block" | "off";
            link_policy: boolean; fail_closed: boolean; datamarking: boolean; ner: boolean };
  limits: { max_input_chars: number; chat_per_minute: number; chat_per_day: number; max_upload_mb: number };
  rag: { top_k: number; min_score: number };
  models: { chat: string; guard: string; embedding: string; moderation: string };
  encryption: { algorithm: "AES-256-GCM"; active_key_id: string; key_count: number };
  audit: { chain: "HMAC-SHA256" }; }
export interface AuditEventOut { id: number; ts: string; user_id: string | null; username: string | null; role: Role | null;
  event_type: string; severity: Severity; ip: string | null; endpoint: string | null; request_id: string | null;
  metadata: Record<string, unknown>; prev_hash: string; hash: string; }
export interface ChainVerification { valid: boolean; checked: number; first_invalid_id: number | null;
  reason: "hash_mismatch" | "prev_hash_mismatch" | null; head_id: number | null; head_hash: string | null; verified_at: string; }

// ---------------------------------------------------------------------------
// Frontend-only helper types (not part of the server contract).
// ---------------------------------------------------------------------------
export interface ErrorEnvelope { error: { code: string; message: string; request_id: string | null; details: unknown } }
export interface ConversationMessages { conversation: ConversationOut; items: MessageOut[]; }
export interface HealthReady { status: "ok" | "degraded"; checks: Record<string, "ok" | "fail">;
  knowledge_base: { documents: number }; version: string; }
