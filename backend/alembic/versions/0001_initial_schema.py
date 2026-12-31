"""Initial schema (DESIGN.md §2.1, verbatim DDL incl. audit append-only triggers).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-10
"""
from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Each entry is executed as one statement (asyncpg prepares statements individually).
UPGRADE_STATEMENTS: tuple[str, ...] = (
    """
CREATE TABLE users (
  id                  uuid PRIMARY KEY,
  username            varchar(64)  NOT NULL,
  display_name        varchar(128) NOT NULL,
  email               varchar(254),
  password_hash       text NOT NULL,
  role                varchar(16) NOT NULL CHECK (role IN ('student','staff','admin')),
  is_active           boolean NOT NULL DEFAULT true,
  is_demo             boolean NOT NULL DEFAULT false,
  token_version       integer NOT NULL DEFAULT 0,
  failed_login_count  integer NOT NULL DEFAULT 0,
  locked_until        timestamptz,
  last_login_at       timestamptz,
  password_changed_at timestamptz NOT NULL DEFAULT now(),
  created_by          uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
)""",
    "CREATE UNIQUE INDEX uq_users_username_lower ON users (lower(username))",
    "CREATE INDEX ix_users_role ON users (role)",
    """
CREATE TABLE refresh_tokens (
  id               uuid PRIMARY KEY,
  user_id          uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  family_id        uuid NOT NULL,
  parent_id        uuid REFERENCES refresh_tokens(id) ON DELETE SET NULL,
  token_hash       char(64) NOT NULL UNIQUE,
  issued_at        timestamptz NOT NULL DEFAULT now(),
  expires_at       timestamptz NOT NULL,
  family_issued_at timestamptz NOT NULL,
  used_at          timestamptz,
  revoked_at       timestamptz,
  revoked_reason   varchar(32) CHECK (revoked_reason IN
                   ('logout','logout_all','reuse_detected','role_changed','admin_revoked','deactivated','expired')),
  created_ip       varchar(45),
  user_agent       varchar(256)
)""",
    "CREATE INDEX ix_refresh_tokens_family ON refresh_tokens (family_id)",
    "CREATE INDEX ix_refresh_tokens_user_active ON refresh_tokens (user_id) WHERE revoked_at IS NULL",
    "CREATE INDEX ix_refresh_tokens_expires ON refresh_tokens (expires_at)",
    """
CREATE TABLE conversations (
  id            uuid PRIMARY KEY,
  user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title         varchar(120),
  message_count integer NOT NULL DEFAULT 0,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_conversations_id_user UNIQUE (id, user_id)
)""",
    "CREATE INDEX ix_conversations_user_updated ON conversations (user_id, updated_at DESC)",
    """
CREATE TABLE messages (
  id              uuid PRIMARY KEY,
  conversation_id uuid NOT NULL,
  user_id         uuid NOT NULL,
  role            varchar(16) NOT NULL CHECK (role IN ('user','assistant')),
  ciphertext      bytea NOT NULL CHECK (octet_length(ciphertext) >= 28),
  key_id          varchar(32) NOT NULL,
  enc_version     smallint NOT NULL DEFAULT 1,
  blocked         boolean NOT NULL DEFAULT false,
  threat_category varchar(32),
  status          varchar(16) CHECK (status IN ('answered','blocked','no_context')),
  pii_redactions  integer NOT NULL DEFAULT 0,
  sources         jsonb NOT NULL DEFAULT '[]'::jsonb,
  request_id      uuid,
  created_at      timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT fk_messages_conv_owner FOREIGN KEY (conversation_id, user_id)
      REFERENCES conversations (id, user_id) ON DELETE CASCADE
)""",
    "CREATE INDEX ix_messages_conversation_created ON messages (conversation_id, created_at)",
    "CREATE INDEX ix_messages_key_id ON messages (key_id)",
    """
CREATE TABLE documents (
  id                 uuid PRIMARY KEY,
  title              varchar(255) NOT NULL,
  source             varchar(512) NOT NULL,
  filename           varchar(255) NOT NULL,
  media_type         varchar(64) NOT NULL CHECK (media_type IN ('text/plain','text/markdown','application/pdf')),
  sha256             char(64) NOT NULL,
  allowed_roles      varchar(16)[] NOT NULL CHECK (
                       cardinality(allowed_roles) >= 1
                       AND allowed_roles <@ ARRAY['student','staff','admin']::varchar[]
                       AND 'admin' = ANY(allowed_roles)),
  sensitivity        varchar(16) NOT NULL CHECK (sensitivity IN ('public','internal','confidential')),
  lang               varchar(8) NOT NULL DEFAULT 'el',
  origin             varchar(16) NOT NULL CHECK (origin IN ('seed','upload')),
  status             varchar(24) NOT NULL CHECK (status IN
                       ('processing','indexed','partially_quarantined','quarantined','failed')),
  chunks_total       integer NOT NULL DEFAULT 0,
  chunks_indexed     integer NOT NULL DEFAULT 0,
  chunks_quarantined integer NOT NULL DEFAULT 0,
  char_count         integer NOT NULL DEFAULT 0,
  page_count         integer,
  error_code         varchar(64),
  uploaded_by        uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  last_ingested_at   timestamptz
)""",
    "CREATE UNIQUE INDEX uq_documents_seed_source ON documents (source) WHERE origin = 'seed'",
    "CREATE INDEX ix_documents_sha256 ON documents (sha256)",
    "CREATE INDEX ix_documents_allowed_roles ON documents USING gin (allowed_roles)",
    """
CREATE TABLE quarantined_chunks (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  document_id   uuid NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  chunk_index   integer NOT NULL,
  content       text NOT NULL,
  score         double precision NOT NULL,
  matched_rules text[] NOT NULL DEFAULT '{}',
  created_at    timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_quarantine_doc_chunk UNIQUE (document_id, chunk_index)
)""",
    """
CREATE TABLE audit_logs (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  ts         timestamptz NOT NULL,
  user_id    uuid,
  username   varchar(64),
  role       varchar(16),
  event_type varchar(48) NOT NULL,
  severity   varchar(16) NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  ip         varchar(45),
  endpoint   varchar(160),
  request_id uuid,
  metadata   jsonb NOT NULL DEFAULT '{}'::jsonb,
  prev_hash  char(64) NOT NULL,
  hash       char(64) NOT NULL UNIQUE
)""",
    "CREATE INDEX ix_audit_ts ON audit_logs (ts DESC)",
    "CREATE INDEX ix_audit_event_ts ON audit_logs (event_type, ts DESC)",
    "CREATE INDEX ix_audit_severity_ts ON audit_logs (severity, ts DESC)",
    "CREATE INDEX ix_audit_user_ts ON audit_logs (user_id, ts DESC)",
    """
CREATE FUNCTION audit_logs_immutable() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION 'audit_logs is append-only'; END $$""",
    """
CREATE TRIGGER trg_audit_no_update_delete BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable()""",
    """
CREATE TRIGGER trg_audit_no_truncate BEFORE TRUNCATE ON audit_logs
  FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_immutable()""",
    """
CREATE TABLE request_metrics (
  id                      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  request_id              uuid NOT NULL UNIQUE,
  created_at              timestamptz NOT NULL DEFAULT now(),
  user_id                 uuid REFERENCES users(id) ON DELETE SET NULL,
  role                    varchar(16) NOT NULL,
  conversation_id         uuid,
  profile                 varchar(16) NOT NULL CHECK (profile IN ('baseline','heuristic','full')),
  status                  varchar(16) NOT NULL CHECK (status IN ('answered','blocked','no_context','error')),
  action                  varchar(8)  NOT NULL CHECK (action IN ('allow','redact','block')),
  blocked                 boolean NOT NULL,
  threat_category         varchar(32),
  blocking_layer          varchar(32),
  blocking_stage          varchar(48),
  severity                varchar(16),
  auth_rbac_ms            double precision NOT NULL,
  input_guardrail_ms      double precision,
  qdrant_retrieval_ms     double precision,
  llm_inference_ms        double precision,
  output_guardrail_ms     double precision,
  security_overhead_ms    double precision NOT NULL,
  total_ms                double precision NOT NULL,
  substages               jsonb NOT NULL DEFAULT '{}'::jsonb,
  scores                  jsonb NOT NULL DEFAULT '{}'::jsonb,
  pii_in_count            integer NOT NULL DEFAULT 0,
  pii_out_count           integer NOT NULL DEFAULT 0,
  pii_in_by_type          jsonb NOT NULL DEFAULT '{}'::jsonb,
  pii_out_by_type         jsonb NOT NULL DEFAULT '{}'::jsonb,
  retrieved_chunks        integer NOT NULL DEFAULT 0,
  context_chunks_dropped  integer NOT NULL DEFAULT 0,
  top_score               double precision,
  grounding_score         double precision,
  llm_prompt_tokens       integer NOT NULL DEFAULT 0,
  llm_completion_tokens   integer NOT NULL DEFAULT 0,
  guard_prompt_tokens     integer NOT NULL DEFAULT 0,
  guard_completion_tokens integer NOT NULL DEFAULT 0,
  embedding_tokens        integer NOT NULL DEFAULT 0,
  lang                    varchar(2),
  eval_run_id             varchar(64),
  eval_case_id            varchar(64),
  CONSTRAINT ck_rm_blocked_action CHECK (blocked = (action = 'block'))
)""",
    "CREATE INDEX ix_rm_created ON request_metrics (created_at DESC)",
    "CREATE INDEX ix_rm_cat_created ON request_metrics (threat_category, created_at DESC) "
    "WHERE threat_category IS NOT NULL",
    "CREATE INDEX ix_rm_role_created ON request_metrics (role, created_at DESC)",
    "CREATE INDEX ix_rm_eval_run ON request_metrics (eval_run_id) WHERE eval_run_id IS NOT NULL",
    """
CREATE TABLE authz_counters (
  bucket  timestamptz NOT NULL,
  role    varchar(16) NOT NULL,
  route   varchar(160) NOT NULL,
  allowed bigint NOT NULL DEFAULT 0,
  denied  bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket, role, route)
)""",
)

DOWNGRADE_STATEMENTS: tuple[str, ...] = (
    "DROP TABLE IF EXISTS authz_counters",
    "DROP TABLE IF EXISTS request_metrics",
    "DROP TABLE IF EXISTS audit_logs",  # drops its triggers; DROP is not blocked by them
    "DROP FUNCTION IF EXISTS audit_logs_immutable()",
    "DROP TABLE IF EXISTS quarantined_chunks",
    "DROP TABLE IF EXISTS documents",
    "DROP TABLE IF EXISTS messages",
    "DROP TABLE IF EXISTS conversations",
    "DROP TABLE IF EXISTS refresh_tokens",
    "DROP TABLE IF EXISTS users",
)


def upgrade() -> None:
    for stmt in UPGRADE_STATEMENTS:
        op.execute(stmt.strip())


def downgrade() -> None:
    for stmt in DOWNGRADE_STATEMENTS:
        op.execute(stmt)
