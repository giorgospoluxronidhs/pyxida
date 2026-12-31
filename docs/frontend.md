# Frontend: React SPA, nginx edge, Dockerfile

Scope: `frontend/**` and this document. The design is in `docs/DESIGN.md` (sections 5, 8 "WS3" and 9).

## 1. Stack and build

| Item | Value |
|---|---|
| Framework | React 19.3.1, react-router-dom 7.18.7 (declarative `BrowserRouter`/`Routes`), recharts 3.11.3 |
| Language | TypeScript 6.0.3, `strict`, `moduleResolution: "bundler"`, `verbatimModuleSyntax`, `noUnused*` |
| Bundler | Vite 8.4.2 + @vitejs/plugin-react 6.3.1; `modulePreload.polyfill=false`, `sourcemap=false`, `assetsInlineLimit=0` |
| Build image | `node:24.24.0-trixie-slim` (glibc) |
| Runtime image | `nginxinc/nginx-unprivileged:1.30.6-alpine`, uid 101, static root `/srv/www` (root-owned, read-only) |

There is no Node on the host. Everything runs in containers:

```bash
# lockfile (only after changing package.json)
docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp -v $PWD/frontend:/app -w /app \
  node:24.24.0-trixie-slim npm install --package-lock-only
# typecheck + production build + nginx image
docker build -t pyxida-frontend:local frontend
# config test
docker run --rm --add-host backend:127.0.0.1 --read-only --tmpfs /tmp pyxida-frontend:local nginx -t
```

The Dockerfile runs `npm ci` when `package-lock.json` exists, otherwise `npm install`. `npm run build` is `tsc --noEmit && vite build`, so a type error fails the image build. The build also fails if `dist/index.html` contains an inline `<script>` body, a `<style>` element or a `style=` attribute.

The admin pages (dashboard, audit, users) are lazy-loaded chunks. recharts (~500 kB) is only downloaded by admins.

## 2. MVC structure (`frontend/src`)

```
models/        data and I/O, no React
  types.ts            DESIGN 5.2 DTOs copied verbatim (+ 3 frontend-only helper types at the bottom)
  constants.ts        stage/sub-stage/category/PII labels, UI regexes (5.3), role->sensitivity mirror, chart palette
  tokenStore.ts       in-memory access token + auth snapshot (external store)
  apiClient.ts        fetch wrapper, error envelope -> ApiError, CSRF, single-flight refresh, retry policy
  textSegments.ts     splits text into plain / PII placeholder / citation segments; Greek detection
  services/*.ts       one module per resource (auth, chat, conversation, document, metrics, audit, user)
controllers/   React hooks, the only layer that calls services
  AuthContext.tsx     AuthProvider (useSyncExternalStore over tokenStore), module-level bootstrap refresh
  useAuth, useDemoAccounts, useAsync/useAction (generic), useChat, useConversations,
  useDocuments/useQuarantine, useMetrics (10 s polling) + useChainVerification, useAudit, useUsers
views/         presentation only
  layout/             AppLayout, NavBar (left sidebar: role-based links + RoleSwitcher), RequireAuth/RequireRole guards
  pages/              Login, Chat, Documents, Dashboard, Audit, Users, Forbidden, NotFound
  components/common   Badge, Spinner, ErrorBanner/Notice, Pagination, RoleSwitcher, KeyValue
  components/chat     ConversationList, MessageList, MessageBubble, ChatInput, SecurityBadges,
                      SecurityDetailsPanel, StageLatencyBar, RedactedText, SourceList, BlockedNotice
  components/dashboard KpiTile, ChartCard, BlockRateChart, CategoryChart (blocks by layer + by profile),
                      PiiChart, LatencyChart, SeverityChart, RoleChart, TimeseriesChart,
                      RecentEventsTable, AuditChainStatus, ActiveControlsPanel
  components/documents UploadForm, DocumentTable, QuarantineTable
```

Routes: `/login`, `/chat`, `/chat/:conversationId` (all roles), `/documents` (staff, admin), `/dashboard`, `/audit`, `/users` (admin). `/` sends admins to the dashboard and everyone else to chat. Guards and hidden navigation are a UI convenience only. Every endpoint is authorised by the server.

## 3. Token handling

- **Access token**: kept only in a module-level variable (`tokenStore.ts`). It is never written to localStorage, sessionStorage, IndexedDB or a cookie. A reload loses it on purpose.
- **Refresh**: the `sa_refresh` HttpOnly cookie is invisible to JS. `POST /auth/refresh` sends `X-CSRF-Token` with the value of the readable `sa_csrf` cookie, which is read *inside* the lock because the previous holder may have rotated it.
- **Single flight**: the client keeps one in-tab promise (`refreshInFlight`) and wraps it in `navigator.locks.request("sa-auth-refresh", {mode:"exclusive"})`, so concurrent refreshes from several tabs, StrictMode double effects or parallel 401s cannot present an already-rotated token. The server treats such reuse as theft (DESIGN 9 risk 9). Without the Web Locks API, the in-tab promise alone is used.
- **Bootstrap**: `authService.bootstrap()` runs once at module load (`AuthContext.tsx`), not in an effect. If there is no `sa_csrf` cookie, the client does not call refresh and starts in the anonymous state.
- **Retry policy** (`apiClient.request`):
  - A 401 with `token_expired` triggers one refresh, then one retry.
  - A 401 with any other code (`token_invalid`, `token_revoked`, `not_authenticated`) ends the session locally with a notice. These codes mean the server ended the session, for example after a role change, deactivation or revocation (R9).
  - A failed refresh (401/403) ends the session.
- **Logout** sends `POST /auth/logout` with CSRF and the bearer (so the jti is denylisted), then always clears local state. **All devices** calls `POST /auth/logout-all`, then `/auth/logout` to clear the cookies.
- Demo role switch: logout first (revoke the current family), then log in as the selected demo account.
- All fetches use `credentials:"same-origin"`, `cache:"no-store"` and `redirect:"error"`.

## 4. Rendering rules (XSS / exfiltration)

- All model, user, document, quarantine-preview and audit-metadata text is rendered as **React text nodes**. The code never uses `dangerouslySetInnerHTML` or `innerHTML`, never renders markdown or HTML, and never auto-links. A grep of `src/` confirms this.
- No `<img>` is built from model or document content, so a planted markdown image cannot trigger a request. CSP `img-src 'self' data:` also blocks it at the browser level.
- Answers use `white-space: pre-wrap`, so line breaks survive without markdown.
- `RedactedText` highlights:
  - PII placeholders with `/\[(AMKA|AFM|STUDENT_ID|EMAIL|PHONE|IBAN|ID_CARD|PERSON|LINK_REMOVED)\]/g`. `[LINK_REMOVED]` is styled red.
  - Citations with `/\[S(\d{1,2})\]/g`. A citation whose label is among the message's `sources` becomes a button that scrolls to and highlights the source. An unknown label is shown amber ("Citation not among returned sources").
- The chat shows the **server-returned** user message (PII already redacted), not the text that was typed.
- Greek: the system font stack includes fonts with Greek coverage (Segoe UI, Noto Sans, Roboto, Helvetica Neue, Arial). Message bodies get `lang="el"|"en"` from the same 30%-Greek-letters rule as the backend, which gives correct hyphenation and screen-reader voice.

## 5. Security panel (chat)

Every live assistant answer shows:
- 5 stage badges in canonical order: pass = green ✓, flag = amber !, block = red ✕, skipped = grey –, error = purple ? ("error (fail-open)"). Each badge has an icon and a label, so colour is never the only cue.
- **Security details** (the latest answer opens automatically):
  - Profile indicator (baseline / heuristic / full), total latency, security overhead (absolute and %), telemetry detail level.
  - `BlockInfo`: category, layer, sub-stage, severity, reason.
  - A stage table with the layer (L1–L6) and a latency bar per stage. Bar widths are relative to the slowest stage of that request. Sub-stage rows show status, category, latency, score and reason, plus a description of each 6.5 sub-stage. With `TELEMETRY_DETAIL=minimal` the server sends null scores and reasons, and the UI simply omits them.
  - PII counts by type for input and output, the allowlisted output PII count, retrieval (chunks, dropped, top score), grounding score, and tokens.

`MessageOut` from history carries no telemetry. Telemetry of answers produced in the current tab is kept in an in-memory `Map` keyed by message id. Older messages show a short "telemetry only for live answers" note plus their stored `blocked`, `threat_category`, `status`, `pii_redactions` and `integrity_ok` badges.

## 6. Other pages

- **Login**: username/password form. When `GET /auth/demo-accounts` returns accounts (DEMO_MODE), one-click buttons appear for each demo user with their role and scope hint. Passwords are never displayed.
- **NavBar** (left sidebar): brand, navigation grouped into Workspace / Administration by role, and at the bottom a demo-account switcher (only in DEMO_MODE), the user's avatar, display name and role pill, Sign out, and All devices.
- **Visual design**: a dark navy sidebar, a light content canvas and one blue accent. Icons are inline SVG (`views/components/common/Icon.tsx`), so the strict CSP needs no external assets or fonts. Chart series use the validated categorical palette in `models/constants.ts` in fixed order, and status colours are always paired with a word or an icon.
- **Documents** (staff/admin):
  - Upload form: file, title, sensitivity, language, allowed roles. Admin is always included and its checkbox is disabled. Staff cannot select `confidential`. A client-side mirror of `normalize_access_metadata` disables submit and explains the problem. After upload the ingest report is shown.
  - Document list with status, chunk counts and a delete button (admin, or the uploader).
  - Quarantine table with score, matched rules and the plain-text preview.
- **Dashboard** (admin):
  - Window selector (1h/24h/7d/30d/all) and an exclude-eval toggle. Polls every 10 s and pauses while the tab is hidden.
  - KPI tiles: requests, block rate, redaction rate, RBAC denial rate with IDOR count, mean/p95 latency, security overhead.
  - Charts: timeseries (total/blocked/redacted), block rate by category, blocks by layer with requests by profile, PII in vs out by type, per-stage latency mean vs p95 (sub-stages in the data table), audit events by severity, audit events by role.
  - Recent high/critical events, an audit-chain verify button (shows the head hash for external anchoring), and an active-controls panel built from `/admin/config`.
  - Banners: a red one when `eval_mode_enabled`, an amber one when demo mode is on in production.
  - Each chart has a "Data table" disclosure for accessibility. Colours come from a CVD-validated categorical order, and severity colours from the status palette.
- **Audit** (admin): filters for event type, severity, user id (UUID-validated), and from/to (local datetime converted to ISO-8601 UTC). Pages of 50. Clicking a row expands its metadata (pretty JSON as text), request id, prev_hash and hash. A chain-verify card is included.
- **Users** (admin):
  - Create form with client-side hints for the username regex and the 12-character minimum.
  - Table with a role select, activate/deactivate, unlock (enabled when locked or failed count > 0) and revoke sessions.
  - Your own row cannot change its role or active state. The server enforces the last-admin rule (409).
  - Confirmations come from `window.confirm`.

## 7. nginx (L0 edge)

Files: `nginx/default.conf` (installed as `/etc/nginx/conf.d/default.conf`, inside the image's `http{}`), `nginx/snippets/security-headers.conf` and `nginx/snippets/proxy-backend.conf`.

- `server_tokens off` (the header is just `Server: nginx`), `listen 8080`, `client_max_body_size 12m`, client timeouts.
- `limit_req_zone` `api` 20 r/s (burst 40, nodelay) and `login` 30 r/m (burst 10, nodelay). `limit_req_status 429`. `location = /api/v1/auth/login` applies both zones.
- `upstream backend { server backend:8000; keepalive 16; }` with HTTP/1.1 and `Connection ""`.
- `/api/`:
  - Sets `X-Forwarded-For $remote_addr` (overwritten, not appended), `X-Real-IP`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and clears `Forwarded`.
  - `proxy_read_timeout 90s`.
  - Upstream copies of the security headers that nginx sets are hidden, so each header appears once, and `Server`/`X-Powered-By` are removed. The backend's `Cache-Control: no-store`, `X-Request-ID` and `Retry-After`/`X-RateLimit-*` pass through.
  - Errors generated by nginx itself (413, 429, 502/503/504) return the JSON error envelope with codes `payload_too_large`, `rate_limited` and `upstream_unavailable`, so the SPA always parses `{error:{…}}`. Errors from the backend pass through untouched (`proxy_intercept_errors` is off).
- `location = /healthz` returns `200 ok`.
- Caching: SPA fallback via `try_files $uri /index.html`. `/assets/` gets `public, max-age=31536000, immutable`. `index.html` and other root files get `no-cache`. Dotfiles return 404.
- `security-headers.conf` is included at server level **and in every location**, including named locations:
  - The CSP exactly as specified.
  - nosniff, `X-Frame-Options DENY`, `Referrer-Policy no-referrer`.
  - A Permissions-Policy that denies every feature.
  - COOP and CORP `same-origin`.
  - `X-Permitted-Cross-Domain-Policies none`.
- Read-only rootfs works with `tmpfs /tmp`. The image's IPv6 entrypoint script reports that it cannot modify the config and skips. Verified with `--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true`.

CSP compatibility:
- Vite emits one external module script and stylesheet with no inline code (the modulepreload polyfill is disabled).
- React and recharts set styles through CSSOM (`element.style`), which `style-src 'self'` allows. A grep of the built bundle found no `setAttribute("style", …)`, no `cssText` and no `<style>` injection.
- The only image loaded is `/favicon.svg`.

## 8. Deviations and decisions to verify at integration

1. **Duplicate security headers**: nginx hides the upstream copies of CSP, nosniff, XFO, Referrer-Policy, Permissions-Policy, COOP, CORP and X-Permitted-Cross-Domain-Policies. If the backend middleware sets a stricter API CSP, nginx's CSP is the one the browser sees.
2. **JSON envelopes from nginx** for 413, 429 and 502–504 on `/api/`. These are not in the design, but they keep the client parsing uniform. Their `request_id` is `null`.
3. **Login location** applies both the `login` and the `api` zones. Because locations do not stack, the alternative would have left login with only the login zone.
4. **Bootstrap requires the `sa_csrf` cookie.** If `sa_csrf` is a session cookie while `sa_refresh` is persistent, a browser restart drops the session. The backend should give `sa_csrf` the same Max-Age as `sa_refresh`.
5. **Recent high/critical events** makes two calls, `GET /admin/audit?severity=high&limit=10` and `?severity=critical&limit=10`, and merges them by `ts`. This assumes `severity` is a single-valued filter.
6. **401 handling**: only `token_expired` triggers a refresh. Any other 401 on an authenticated call clears the session, because the server ended it.
7. **logout-all** is followed by `POST /auth/logout` with CSRF to clear the cookies. This assumes logout stays idempotent after the family has been revoked.
8. **Upload size hint** uses the default 10 MB, because `/admin/config` is admin-only. The server's 413 is authoritative.
9. **Upload `allowed_roles`** always includes `admin` in the multipart field, matching the DB CHECK and `normalize_access_metadata`.
10. **Conversation sidebar** shows the latest 100 conversations without pagination.
11. **Default landing page** for admins is the dashboard.
12. **HSTS** is not set, because the stack is served over plain `http://localhost:8080` (DESIGN 9 risk 8). Add `Strict-Transport-Security` to the snippet when TLS is terminated in front.
13. **Telemetry in history**: the API does not store telemetry with messages, so security panels exist only for answers produced in the current tab.
