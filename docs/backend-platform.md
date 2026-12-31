# Backend platform: internals

This covers the FastAPI app, auth, crypto, audit, metrics, persistence and operations. The AI engines (`backend/app/ai`, see ai-security-engines.md) are consumed only through `app/ai/contracts.py`.

## Layout

- `app/main.py`: `create_app(settings=None, *, engines=None, redis=None)`.
  - The lifespan builds the async engine, session factory, Redis client, `MessageCipher`, `AuditService` and `MetricsRecorder`.
  - If `engines` is None, it lazily imports `app.ai.factory.build_ai_engines` and awaits `startup()`.
  - `uvicorn app.main:app` works through a module-level `__getattr__`, so importing the module never builds the app.
- `app/security/middleware.py`: pure-ASGI middleware.
  - Generates the request id and `t_start`.
  - Adds the API security headers.
  - Turns any unhandled exception into a 500 envelope, keeping `X-Request-ID`.
- `app/core/errors.py`: the `AppError` hierarchy plus handlers for AppError, RequestValidationError (strips `input`/`ctx`), HTTPException and `AIEngineError` (mapped to 503/415/422).
- `app/core/logging.py`: a JSON formatter and a redacting filter.
  - The filter scrubs bearer tokens, JWTs, `password=`-style pairs, `sk-` keys, DSN passwords, and the literal canary, JWT secret, HMAC key and OpenAI key.
  - Application code never logs message text.
- `app/core/request_context.py`: `RequestContext` carries the request id, `t_start`, ip, the route-template endpoint, the auth sub-stage results and the eval context.
  - FastAPI 0.167 stores only the innermost router's template in `scope["route"].path`, so `template_for()` rebuilds the full template from the static prefix of the actual path.
  - As a result, audit `endpoint` and `authz_counters.route` never contain raw ids.

## Authentication

- **Passwords:** argon2id with argon2-cffi defaults (RFC 9106 low-memory: t=3, m=64 MiB, p=4), run off the event loop.
  - Unknown users get a dummy verify, for timing equalisation.
  - Hashes are rehashed on login if parameters change.
- **Access JWT:** HS256 only.
  - The `alg` header is checked before decoding, so `none` and `HS512` are rejected.
  - Claims are validated per §6.6: require exp/iat/nbf/iss/aud/sub/jti, `type=access`, a UUID sub, a known role, and an int `ver`.
  - Leeway is `JWT_LEEWAY_S`.
- **Per-request checks** (`get_current_user`):
  1. `jwt_verify`
  2. `revocation_check`: Redis `jwt:deny:{jti}`. If Redis is down, the request fails closed with 503 unless `REDIS_FAIL_OPEN`.
  3. `user_state_check`: DB row exists, `is_active`, and `token_version == ver`. The role always comes from the DB (R9).
- **Rejection audit:** rejections are audited as `token_rejected` (low). Expired tokens and a missing bearer are not audited.
- **Refresh tokens:** opaque, 256-bit, stored as sha256 hex.
  - Rotation runs under `SELECT … FOR UPDATE`. A child token keeps `family_id` and `family_issued_at`. Expiry is `min(now + REFRESH_TOKEN_TTL_S, family_issued_at + REFRESH_FAMILY_MAX_AGE_S)`.
  - Presenting an already-rotated token revokes the whole family (`reuse_detected`), bumps `token_version` (which kills outstanding access tokens) and audits `refresh_token_reuse` (high). There is no grace window.
- **Lockout:**
  - Each failed password increments `failed_login_count`. At `LOGIN_MAX_FAILURES` the account gets `locked_until = now + LOGIN_LOCKOUT_S` and `account_locked` is audited.
  - A locked login returns a generic 429, even with the correct password.
  - The IP throttle is a Redis ZSET (`rl:login:ip:{ip}`) of failed attempts only, with limit `LOGIN_IP_MAX_ATTEMPTS` per `LOGIN_IP_WINDOW_S`.
  - Admins can unlock accounts.
- **CSRF:** double-submit (`X-CSRF-Token` must equal the `sa_csrf` cookie, constant-time comparison) plus an Origin check against `PUBLIC_ORIGIN` (normalised scheme://host[:port]). Login checks only the Origin.

## Authorization

- `app/security/rbac.py` holds the §5.3 matrix.
- `require_permission(*perms)` records the `permission_check` sub-stage, then upserts `authz_counters`: an hour bucket per (role, route template), with allowed/denied incremented in its own transaction.
- On denial it audits `rbac_denied` (reason=role, medium) and returns 403.
- **Ownership:**
  - Conversation queries are always scoped to `(id, user_id)`.
  - A miss returns 404 and is audited as `rbac_denied` (reason=ownership, high).
  - On `/chat` the miss also gets a request_metrics row (`blocked`, `rbac_denied`, layer `auth_rbac`, stage `ownership_check`).
  - Admins cannot read or decrypt other users' conversations (R14).
- **Documents:**
  - Staff visibility is `allowed_roles @> {staff}`. Invisible documents return 404.
  - Staff can delete only their own uploads; deleting a visible document they did not upload is 403.
  - Staff cannot upload confidential documents (403, audited).

## Message encryption

- AES-256-GCM with a random 96-bit nonce. The blob is `nonce || ct || tag` and `key_id` is stored in its own column.
- AAD = `msg:v1:{conversation_id}:{user_id}:{message_id}`. Moving a ciphertext to another row fails authentication.
- History reads report `integrity_ok=false` plus a critical `integrity_failure` audit.
- **Key ring:** `MESSAGE_ENCRYPTION_KEYS=k1:<b64url>,k0:<b64url>`, with `MESSAGE_ENCRYPTION_ACTIVE_KEY_ID` selecting the encryption key.
- **Rotation:**
  1. Add the new key and make it active, keeping the old key in the ring.
  2. Run `python -m app.cli.manage rotate-keys` (re-encrypts, paginated by id).
  3. Remove the old key.
- Only redacted text is stored when PII redaction is enabled. Baseline stores the original text, which is still encrypted.
- Conversation titles of chat-created conversations stay NULL. Deriving them from message content would put plaintext outside the encrypted column.

## Audit log

- Canonical JSON, HMAC and genesis follow §2.1 exactly (`app/services/audit_service.py`).
- Each event is inserted in its own session and transaction:
  1. `pg_advisory_xact_lock(7316402219)`
  2. read the last hash
  3. INSERT
  4. COMMIT
- Audit rows therefore survive request rollbacks, and the lock never leaks.
- DB triggers forbid UPDATE, DELETE and TRUNCATE.
- `verify_chain()` walks `ORDER BY id` in batches. It reports `prev_hash_mismatch` or `hash_mismatch` at the first bad row, and returns `head_id`/`head_hash` for external anchoring. Tail truncation is undetectable without an anchor; that is a documented limitation.
- **Metadata sanitiser:**
  - Allows primitives, lists and dicts; depth ≤3; ≤50 items.
  - Strings are capped at 256 chars, with control characters stripped.
  - Floats are rounded to 4 dp; NaN and Inf become null.
  - Keys matching `pass|secret|token|authorization|cookie|api[_-]?key|canary` are dropped.
- **Block events store** `input_sha256`, `input_len`, `matched_rules`, per-sub-stage `scores` and a `preview`. The preview is ≤120 chars and always PII-redacted: under baseline it is redacted through the PII engine just for the preview. Raw prompts are never stored.
- **Failure policy:** a failed audit insert is logged at ERROR and does not fail the request (availability). Treat such log lines as an alert.

## Chat orchestration

`app/services/chat_service.py` follows §6.6 step by step:

1. Eval resolution.
2. `ownership_check`.
3. `rate_limit`: a 60 s ZSET plus a daily INCR quota. An eval key bypasses it.
4. Input guard.
5. Choose the stored text: `din.redaction.text`, else `din.text`, else the raw text.
6. If the input is blocked: fallback answer.
7. Retrieve with `din.text`. No chunks means `no_context` without calling the LLM.
8. History: last `RAG_HISTORY_TURNS×2` non-blocked messages, each capped at 600 chars.
9. Generate, then run the output guard.
10. If the output is blocked: fallback answer, and both messages are flagged `blocked`, so the turn is excluded from future history (R13).
11. Encrypt and persist.
12. Audit: the block event per the §6.1 mapping, and `pii_redacted` for input (low) and output (medium).
13. Telemetry, then request_metrics in a separate transaction.

Block severity is the §6.1 default for the event, raised to the engine's severity if that is higher. An output-layer `system_prompt_leak` is always critical.

`AIEngineError` triggers a rollback, a metrics row with `status=error`, and then 503 (`guardrail_unavailable` or `upstream_unavailable`).

## Telemetry and metrics

- **Stage status** (`telemetry.py`):
  - `skipped`: the stage was not executed.
  - `block`: this layer blocked.
  - `flag`: any sub-stage is flag/error/block, or the action is redact.
  - `pass`: otherwise.
- **`security_overhead_ms`:** auth + input + output + `rbac_postfilter` + `context_scan`.
- **Primary `threat_category`:** chosen in the §3.1 order. Input-only PII never sets a category.
- **`action`:** `block` if blocked; `redact` if any input/output redaction happened; otherwise `allow`.
- **Dashboard SQL:** in `repositories/metrics_repo.py`, implementing the §3.1 formulas. Windows are `[from, to)`. `exclude_eval` filters `eval_run_id IS NULL`.
- **`authz_counters`:** includes the hour bucket that contains `from`, since buckets are hour-truncated.
- **Percentiles:** `percentile_cont` (linear), matching the eval's numpy `method="linear"`.

## Documents and knowledge base

- **Upload sequence:**
  1. Quota check.
  2. Access metadata via `normalize_access_metadata` (422 if inconsistent).
  3. Filename sanitised (basename, NFKC, `[\w.-]`).
  4. Size cap while streaming (413).
  5. `detect_media_type` (415).
  6. sha256 duplicate check (409).
  7. Row inserted as `processing`.
  8. `Ingestor.ingest`.
  9. Counts, status and quarantined chunks persisted (content ≤4000 chars, NUL-stripped).
- If ingestion fails, the row and any points are removed, so a fixed file can be re-uploaded.
- **Status rules:**
  - 0 chunks → failed (the upload gets 422).
  - All chunks quarantined → `quarantined`.
  - Some quarantined → `partially_quarantined`.
  - None quarantined → `indexed`.
- **KB seeding** (`kb_seed_service.py`, R6):
  - Uses `load_kb_entries(KB_DIR)` and deterministic `doc_id`s.
  - Re-ingests only when the sha256, roles, sensitivity, title or language changed, the previous status was failed/processing, or Qdrant holds fewer points than `chunks_indexed` (for example after the volume was wiped).
  - Deletes seed documents whose file disappeared (vectors first).
  - Runs under a session-level `pg_try_advisory_lock(7316402220)` on a dedicated connection, explicitly unlocked on that same connection.
  - `KB_SEED_STRICT=true` turns manifest or ingestion errors into a non-zero exit.

## Operations

- **Entrypoint:** `manage wait-deps` (postgres, redis, qdrant `/readyz`) → `alembic upgrade head` → `manage bootstrap` (demo users if `SEED_DEMO_USERS`; KB if `KB_AUTO_SEED`) → `exec uvicorn …`.
- **CLI** (`python -m app.cli.manage`):

  | Command | What it does |
  |---|---|
  | `wait-deps` | waits for postgres, redis and qdrant |
  | `bootstrap` | demo users + knowledge base (idempotent) |
  | `seed-users` | creates missing demo users; existing demo users get their password re-synced from env, with sessions revoked |
  | `create-user` | `--username --role [--display-name --email] [--password-stdin]`; the password is never accepted as a CLI argument |
  | `ingest-kb` | `[--force]` |
  | `verify-audit` | exits 1 if the chain is invalid |
  | `rotate-keys` | re-encrypts messages under the active key |
  | `purge-expired-tokens` | `[--grace-days N]` |

- **Image:** `python:3.12.16-slim-trixie`, multi-stage.
  - The venv includes the spaCy model wheels.
  - tiktoken `cl100k_base`/`o200k_base` are baked into `/opt/tiktoken`.
  - Code is owned by root and read-only; the process runs as `USER 10001`.
  - Works with a read-only rootfs plus `tmpfs /tmp`.
  - Builds with the classic builder (no BuildKit-only flags).
- **Tests:**
  - Unit (no services needed): `uv run pytest tests/platform`.
  - Integration: `TEST_DATABASE_URL=postgresql+asyncpg://… TEST_REDIS_URL=redis://… uv run pytest tests/platform`. The schema comes from the real Alembic migration; tables are reset per test by temporarily disabling the audit triggers as the table owner.

## Deviations and clarifications relative to DESIGN.md

1. **Eval run/case ids** are recorded only together with a valid eval key, the same as the profile override. Otherwise any user could tag their traffic and hide it behind `exclude_eval=true`.
2. **Upload defaults:** when `allowed_roles` or `sensitivity` are omitted, the defaults are `staff,admin` / `internal` (least exposure, the same as the manifest defaults). The design does not specify defaults.
3. **Output-blocked turns** flag both the user and the assistant message `blocked=true`, so the whole turn is excluded from LLM history (R13). The user message's `threat_category` is set only for input-layer blocks.
4. **Chat-created conversations keep `title = NULL`** (see Message encryption). `POST /conversations` titles are PII-redacted as specified.
5. **Audit insert failures are logged, not raised** (availability over strictness). This is a deliberate trade-off to discuss in the thesis.
6. **`create_app` has an extra keyword-only `redis=` parameter** for tests. The documented signature is otherwise unchanged.
7. **`/auth/logout` without a refresh cookie** performs only the Origin check (there is nothing to protect by CSRF) and still returns 204. With a cookie, `X-CSRF-Token` is required.
8. **The login IP throttle counts failed attempts**, not all attempts, so legitimate users behind the shared bridge IP are not throttled (risk 22).
9. **`rbac.denied_by_role`** may include roles with 0 denials.
10. **`/health/ready` 503** returns the readiness body specified in §5.3, not the error envelope.
11. **Severity escalation:** an engine-provided severity higher than the §6.1 default is kept, for example a critical toxicity verdict.
12. **`app/core/config.py`** has no new fields or properties. Only lint fixes were made: an unused import was removed and a quoted annotation unquoted.
