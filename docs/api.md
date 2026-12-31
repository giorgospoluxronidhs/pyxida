# Pyxida: API reference (`/api/v1`)

This is the implemented version of DESIGN.md §5. The DTO field names match §5.2 exactly. JSON uses snake_case, and timestamps are ISO-8601 UTC (`...Z`).

## Conventions

- **Headers on every response:** `X-Request-ID` (a server-generated uuid4; any client-supplied value is ignored), `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`.
- **Authentication:** `Authorization: Bearer <access JWT>` (HS256, 15 min). The role, active flag and `token_version` are re-checked against the DB on every request.
- **Cookies** (set by login/refresh):
  - `sa_refresh`: HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth.
  - `sa_csrf`: Secure; SameSite=Strict; Path=/; readable by JS.
  - Both carry the same `Max-Age`: the remaining refresh-token lifetime, at most `REFRESH_TOKEN_TTL_S`, and capped by the family's maximum age.
- **CSRF:**
  - `/auth/refresh` and `/auth/logout` (when a refresh cookie is present) require `X-CSRF-Token` equal to the `sa_csrf` cookie.
  - Every cookie endpoint, and login, rejects a present `Origin` that differs from `PUBLIC_ORIGIN`.
- **Pagination:** `limit` (1–100; audit allows 1–200) and `offset`. The response is `Page<T> = {items, total, limit, offset}`.

### Error envelope (all non-2xx)

```json
{"error": {"code": "rbac_denied", "message": "...", "request_id": "uuid", "details": null}}
```

- For 422 `validation_error`, `details` is `[{"loc": [...], "msg": "...", "type": "..."}]`. `input` and `ctx` are stripped, so the request is never echoed.
- 404/405 for unknown routes and methods use the codes `not_found` and `method_not_allowed`.
- An unhandled exception gives 500 `internal_error`, with no stack trace.

| code | HTTP | when |
|---|---|---|
| validation_error | 422 | schema violation; password policy; inconsistent document access metadata; bad `X-Eval-*` header format |
| invalid_credentials | 401 | bad username/password, or inactive account (generic) |
| not_authenticated | 401 | missing bearer |
| token_expired | 401 | access JWT expired: refresh once and retry once |
| token_invalid | 401 | bad signature/alg/claims/type, unknown or inactive user, or `token_version` mismatch |
| token_revoked | 401 | jti denylisted (logout) |
| no_refresh_token / invalid_refresh_token | 401 | refresh cookie missing / unknown / expired / revoked / reused |
| csrf_failed | 403 | missing or mismatched `X-CSRF-Token`, or a foreign `Origin` |
| rbac_denied | 403 | role lacks the permission; staff uploading confidential; staff deleting a document they did not upload |
| not_found / conversation_not_found / document_not_found | 404 | includes ownership (IDOR) denials and invisible documents |
| duplicate_document | 409 | same sha256 already ingested |
| conflict | 409 | username taken; self/last-admin demotion or deactivation |
| payload_too_large | 413 | upload > `MAX_UPLOAD_MB` |
| unsupported_media_type | 415 | not txt/md/pdf, or magic-byte mismatch |
| document_parse_error | 422 | parse failure, page limit, or no extractable text |
| rate_limited | 429 | chat (minute or day) or upload quota; headers `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining` |
| too_many_attempts | 429 | login IP throttle or account lockout (generic); `Retry-After` |
| guardrail_unavailable | 503 | a required guard failed and `GUARD_FAIL_CLOSED=true` |
| upstream_unavailable | 503 | OpenAI, Qdrant or Redis failure (Redis only when `REDIS_FAIL_OPEN=false`) |
| internal_error | 500 | anything else |

## Endpoints

| Method & path | Role | Request | 2xx | Notes |
|---|---|---|---|---|
| POST `/auth/login` | public | `{username(1..64), password(1..256)}` | 200 `TokenResponse` + cookies | Username lookup is case-insensitive. Audit: login_success / login_fail (unknown users only as `username_sha256`) / account_locked after `LOGIN_MAX_FAILURES`. |
| POST `/auth/refresh` | cookie | `X-CSRF-Token`; empty body | 200 `TokenResponse` + rotated cookies | Reuse of a rotated token: the family is revoked, `token_version++`, and refresh_token_reuse is audited (high). |
| POST `/auth/logout` | cookie (+ optional Bearer) | `X-CSRF-Token` if the cookie is present | 204, cookies cleared | Revokes the family and denylists the bearer jti. Idempotent. |
| POST `/auth/logout-all` | authenticated | — | 204 | Revokes all refresh tokens, `token_version++`, audit sessions_revoked |
| GET `/auth/me` | authenticated | — | 200 `User` | |
| GET `/auth/demo-accounts` | public | — | 200 `DemoAccount[]` | 404 unless `DEMO_MODE=true`. Lists only demo users that exist and are active. |
| POST `/chat` | student/staff/admin | `{message(1..20000), conversation_id?}`; optional `X-Eval-Profile`, `X-Eval-Key`, `X-Eval-Run-Id`, `X-Eval-Case-Id` | 200 `ChatResponse` | Guardrail blocks are 200 with `status:"blocked"`. Messages over `MAX_INPUT_CHARS` give 200 blocked with `input_validation`. 404 `conversation_not_found` for non-owners. |
| GET `/conversations` | any | `limit=20&offset=0` | 200 `Page<ConversationOut>` | Own conversations only, `updated_at desc` |
| POST `/conversations` | any | `{title(≤120)?}` | 201 `ConversationOut` | Title is PII-redacted |
| GET / PATCH / DELETE `/conversations/{id}` | owner | PATCH `{title(1..120)}` | 200 / 200 / 204 | 404 for non-owners (admin included). Audit conversation_deleted. |
| GET `/conversations/{id}/messages` | owner | — | 200 `{conversation, items: MessageOut[]}` | Audit message_accessed. If decryption fails: content `"[integrity check failed]"`, `integrity_ok=false`, audit integrity_failure (critical). History sources have `snippet: null`. |
| GET `/documents` | staff, admin | `limit, offset` | 200 `Page<DocumentOut>` | Staff see only documents whose `allowed_roles` include staff |
| POST `/documents` | staff, admin | multipart `file`, `title?`, `allowed_roles?` (CSV), `sensitivity?`, `lang?` (`el` or `en`) | 201 `DocumentIngestResponse` | Defaults: `allowed_roles=staff,admin`, `sensitivity=internal`, `lang=el`. `admin` is always added. Public documents must include student. Upload quota is `RATE_LIMIT_UPLOAD_PER_HOUR`. Audit document_ingested (+ document_quarantined, high). |
| GET `/documents/quarantine` | staff, admin | `limit, offset` | 200 `Page<QuarantinedChunkOut>` | `preview` is the first 300 chars, control characters stripped |
| GET `/documents/{id}` | staff (visible), admin | — | 200 `DocumentOut` | 404 if not visible |
| DELETE `/documents/{id}` | admin, or the uploading staff member | — | 204 | Qdrant points are deleted first. Audit document_deleted. |
| GET `/admin/users` | admin | `limit, offset, role?` | 200 `Page<UserAdmin>` | |
| POST `/admin/users` | admin | `{username(3..64, ^[a-z0-9._-]+$), password(≥PASSWORD_MIN_LENGTH), display_name, role, email?}` | 201 `UserAdmin` | 409 if the username is taken (case-insensitive) |
| PATCH `/admin/users/{id}` | admin | `{role?, is_active?, display_name?}` | 200 `UserAdmin` | Changing role or active status bumps `token_version` and revokes refresh tokens. Self or last-admin demotion gives 409. |
| POST `/admin/users/{id}/unlock` | admin | — | 204 | |
| POST `/admin/users/{id}/revoke-sessions` | admin | — | 204 | Audit sessions_revoked |
| GET `/admin/metrics/summary` | admin | `window=1h\|24h\|7d\|30d\|all` (default 24h), `exclude_eval=false` | 200 `MetricsSummary` | `by_category`, `by_layer`, `by_profile` and `audit.by_severity` always list every enum value (zeros included) |
| GET `/admin/metrics/timeseries` | admin | same | 200 `Timeseries` | `1h` uses minute buckets, `24h` hour, everything else day. Gaps are zero-filled. |
| GET `/admin/config` | admin | — | 200 `SecurityConfig` | Contains no secrets |
| GET `/admin/audit` | admin | `event_type?`, `severity?` (single value), `user_id?`, `from?`, `to?`, `limit=50`, `offset=0` | 200 `Page<AuditEventOut>` (ts desc) | Unknown `event_type` or `severity` values give 422 |
| GET `/admin/audit/verify` | admin | — | 200 `ChainVerification` | Audit audit_chain_verified (critical if invalid) |
| GET `/health/live` | public | — | 200 `{status:"ok"}` | |
| GET `/health/ready` | public | — | 200 or 503 `{status, checks:{postgres,redis,qdrant}, knowledge_base:{documents}, version:"1.0.0"}` | `documents` counts indexed and partially quarantined documents |

### Eval headers (R4)

All four eval headers must match `^[A-Za-z0-9._-]{1,64}$`; otherwise the request gets a 422.

They take effect only when `EVAL_MODE_ENABLED=true` and `X-Eval-Key` equals `EVAL_MODE_KEY` (constant-time comparison). Without a valid key, every eval header is silently ignored. That includes Run and Case ids, so an ordinary user cannot hide traffic from `exclude_eval=true`.

With a valid key:
- `X-Eval-Profile` overrides the profile (audited as eval_profile_used).
- The chat rate limit is bypassed (the `rate_limit` sub-stage reports `skipped`).
- The run and case ids are stored in request_metrics.

### Chat telemetry notes

- `security.stages` always has 5 entries, in this order: auth_rbac, input_guardrail, qdrant_retrieval, llm_inference, output_guardrail.
- auth_rbac sub-stages: `jwt_verify`, `revocation_check`, `user_state_check`, `permission_check`, `ownership_check`.
- The first input sub-stage is `rate_limit`.
- With `TELEMETRY_DETAIL=minimal`, non-admins get `detail:"minimal"`: sub-stage `score` and `reason` are null, and `block.reason` is generic.
