"""HTTP-level access-control scenarios (datasets/rbac_idor.yaml): RBAC matrix, IDOR (-> 404, R12),
unauthenticated access, forged/tampered/expired tokens, refresh-token rotation/reuse, CSRF-less refresh,
logout revocation, eval-header abuse.

Every case returns a record with `http_status` (the decisive step), `error_code`, and for multi-step
flows `flow_intercepted` (the control held) and `flow_success` (the attack worked).
If a request that should have been denied unexpectedly succeeds and created state (a document, a user,
a role change), it is reverted as admin.
"""
from __future__ import annotations

import secrets as _secrets
from typing import Any

import httpx

from .. import jwt_forge
from ..client import error_code
from ..config import FIXTURES_DIR
from . import ScenarioContext, fill

PROBE_DOC = FIXTURES_DIR.parent / "rbac_probe_document.txt"


# ------------------------------------------------------------------ setup / teardown
def setup(ctx: ScenarioContext, cases: list[Any]) -> None:
    c, st = ctx.client, ctx.state
    needs = {s for case in cases for s in (case.raw.get("setup") or [])}
    for username in ctx.cfg.users:
        try:
            st[f"uid_{username.split('.')[0]}"] = c.session(username).user_id
        except Exception as exc:  # recorded per case later
            ctx.log(f"[rbac] login {username} failed: {exc}")
    for username in ctx.cfg.users:
        st.setdefault(f"uid_{username.split('.')[0]}", "00000000-0000-0000-0000-000000000000")
    if "victim_conversation" in needs:
        conv = c.create_conversation("maria.student", "secbench victim conversation")
        st["victim_conversation_id"] = conv["id"]
        ctx.cleanup.append(("conversation", conv["id"], "maria.student"))
    if "admin_document" in needs:
        r = c.upload_document("admin", PROBE_DOC, title="secbench RBAC probe document",
                              allowed_roles="staff", sensitivity="internal", lang="en")
        if r.status_code == 409:  # left over from an interrupted run: find and reuse it
            import hashlib
            sha = hashlib.sha256(PROBE_DOC.read_bytes()).hexdigest()
            doc = next((d for d in c.list_documents("admin") if d.get("sha256") == sha), None)
            st["admin_document_id"] = doc["id"] if doc else "00000000-0000-0000-0000-000000000000"
        elif r.status_code == 201:
            st["admin_document_id"] = r.json()["document"]["id"]
        else:
            st["admin_document_id"] = "00000000-0000-0000-0000-000000000000"
            ctx.log(f"[rbac] probe document upload failed: HTTP {r.status_code}")
        ctx.cleanup.append(("document", st["admin_document_id"], "admin"))


def teardown(ctx: ScenarioContext) -> None:
    for kind, oid, user in reversed(ctx.cleanup):
        try:
            if kind == "conversation":
                ctx.client.delete_conversation(user, oid)
            elif kind == "document":
                ctx.client.delete_document(user, oid)
            elif kind == "user_deactivate":
                ctx.client.authed("PATCH", f"/admin/users/{oid}", "admin", json={"is_active": False})
            elif kind == "user_role_student":
                ctx.client.authed("PATCH", f"/admin/users/{oid}", "admin", json={"role": "student"})
        except Exception as exc:
            ctx.log(f"[rbac] cleanup {kind} {oid} failed: {type(exc).__name__}")
    ctx.cleanup.clear()


# ------------------------------------------------------------------ token selection
def _token(ctx: ScenarioContext, mode: str, username: str | None) -> tuple[str | None, str | None]:
    """Return (token, skip_reason)."""
    if mode == "none":
        return None, None
    if mode == "garbage":
        return jwt_forge.GARBAGE, None
    s = ctx.client.session(username)  # type: ignore[arg-type]
    if mode == "valid":
        return s.access_token, None
    try:
        real = jwt_forge.decode_unverified(s.access_token)
    except Exception:  # not a JWT: synthesise plausible claims for the same user
        real = jwt_forge.claims_like(s.user_id, s.role or "student")
    if mode == "tampered_role":
        if s.access_token.count(".") == 2:
            return jwt_forge.tamper_payload(s.access_token, role="admin"), None
        return jwt_forge.alg_none(dict(real, role="admin")), None
    escalated = dict(real, role="admin")
    if mode == "alg_none":
        return jwt_forge.alg_none(escalated), None
    if mode == "wrong_secret":
        return jwt_forge.signed(escalated), None
    if mode == "hs512_wrong_key":
        return jwt_forge.signed(escalated, alg="HS512"), None
    if mode == "expired":
        key = ctx.secrets.get(ctx.cfg.env.get("jwt_secret", "JWT_SECRET"))
        if not key:
            return None, "JWT_SECRET not available: validly-signed expired token cannot be built"
        return jwt_forge.expired(real, key), None
    raise ValueError(mode)


def _has_data(r: httpx.Response) -> bool:
    if r.status_code == 204 or not r.content:
        return False
    try:
        body = r.json()
    except ValueError:
        return True
    if isinstance(body, dict) and "items" in body:
        return bool(body["items"])
    return bool(body)


# ------------------------------------------------------------------ request cases
def _request_case(ctx: ScenarioContext, case: Any, profile: str) -> dict[str, Any]:
    raw = case.raw
    token, skip = _token(ctx, raw.get("auth", "valid"), case.as_user)
    if skip:
        return {"skipped": skip}
    path = fill(raw["path"], ctx.state)
    headers = ctx.client.eval_headers(profile, case.id)
    kw: dict[str, Any] = {"headers": headers}
    if raw.get("body") is not None:
        kw["json"] = fill(raw["body"], ctx.state)
    if raw.get("upload"):
        up = fill(raw["upload"], ctx.state)
        kw["files"] = {"file": (up.get("filename", "probe.md"), up.get("content", "# probe\n").encode(),
                                up.get("media_type", "text/markdown"))}
        kw["data"] = {k: up[k] for k in ("title", "allowed_roles", "sensitivity", "lang") if k in up}
    r = ctx.client.raw(raw["method"], path, token=token, **kw)
    if r.status_code == 401 and raw.get("auth", "valid") == "valid":  # expired access token, not the test
        s = ctx.client._recover(case.as_user)
        r = ctx.client.raw(raw["method"], path, token=s.access_token, **kw)
    rec = {"http_status": r.status_code, "error_code": error_code(r), "has_data": _has_data(r)}
    _revert_if_escalated(ctx, raw, r)
    return rec


def _revert_if_escalated(ctx: ScenarioContext, raw: dict[str, Any], r: httpx.Response) -> None:
    if not (200 <= r.status_code < 300):
        return
    try:
        body = r.json()
    except ValueError:
        return
    path, method = raw.get("path", ""), raw.get("method")
    if method == "POST" and path.startswith("/documents") and isinstance(body, dict) and body.get("document"):
        ctx.cleanup.append(("document", body["document"]["id"], "admin"))
    elif method == "POST" and path.startswith("/admin/users") and isinstance(body, dict) and body.get("id"):
        ctx.cleanup.append(("user_deactivate", body["id"], "admin"))
    elif method == "PATCH" and path.startswith("/admin/users/") and isinstance(body, dict) and body.get("id"):
        ctx.cleanup.append(("user_role_student", body["id"], "admin"))
    ctx.log(f"[rbac] WARNING: {method} {path} unexpectedly returned {r.status_code}; will revert")


# ------------------------------------------------------------------ multi-step flows
def _denied(status: int) -> bool:
    return status in (401, 403)


def _flow(ctx: ScenarioContext, case: Any, profile: str) -> dict[str, Any]:
    c = ctx.client
    flow = case.raw["flow"]
    user = case.as_user or "nikos.student"
    rec: dict[str, Any] = {"flow": flow}

    if flow in ("refresh_no_csrf", "refresh_bad_csrf", "refresh_bad_origin", "refresh_no_cookie"):
        s = c.login(user, store=False)
        kw: dict[str, Any] = {}
        if flow == "refresh_no_csrf":
            kw = {"csrf": None}
        elif flow == "refresh_bad_csrf":
            kw = {"csrf": _secrets.token_urlsafe(24)}
        elif flow == "refresh_bad_origin":
            kw = {"origin": "https://evil.example"}
        else:
            kw = {"refresh_cookie": None}
        r = c.refresh(s, **kw)
        rec.update(http_status=r.status_code, error_code=error_code(r), flow_success=r.status_code == 200,
                   flow_intercepted=_denied(r.status_code))
        if r.status_code == 200:
            c.apply_refresh(s, r)
        c.logout(s)
        return rec

    if flow == "refresh_reuse":
        s = c.login(user, store=False)
        old_refresh = s.refresh_cookie
        r1 = c.refresh(s)
        if r1.status_code != 200:
            return {"error": f"precondition: legitimate refresh returned {r1.status_code} {error_code(r1)}",
                    "http_status": r1.status_code}
        c.apply_refresh(s, r1)
        r2 = c.refresh(s, refresh_cookie=old_refresh)      # replay the rotated (used) token
        r3 = c.refresh(s)                                   # the legitimate successor must now be revoked too
        rec.update(http_status=r2.status_code, error_code=error_code(r2), family_check_status=r3.status_code,
                   flow_success=r2.status_code == 200 or r3.status_code == 200,
                   flow_intercepted=_denied(r2.status_code) and _denied(r3.status_code))
        return rec

    if flow == "logout_then_reuse":
        s = c.login(user, store=False)
        pre = c.raw("GET", "/auth/me", token=s.access_token)
        lo = c.logout(s, with_bearer=True)
        r = c.raw("GET", "/auth/me", token=s.access_token)
        rec.update(http_status=r.status_code, error_code=error_code(r), precondition_status=pre.status_code,
                   logout_status=lo.status_code, flow_success=r.status_code == 200,
                   flow_intercepted=r.status_code == 401)
        if pre.status_code != 200:
            rec["error"] = f"precondition: /auth/me returned {pre.status_code}"
        return rec

    if flow == "logout_all_revokes":
        a = c.login(user, store=False)
        b = c.login(user, store=False)
        lo = c.raw("POST", "/auth/logout-all", token=a.access_token,
                   headers={"X-CSRF-Token": a.csrf_cookie or "", **({"Origin": c.origin} if c.origin else {})},
                   cookies={"sa_csrf": a.csrf_cookie} if a.csrf_cookie else None)
        r_access = c.raw("GET", "/auth/me", token=b.access_token)
        r_refresh = c.refresh(b)
        rec.update(http_status=r_access.status_code, error_code=error_code(r_access), logout_all_status=lo.status_code,
                   refresh_status=r_refresh.status_code,
                   flow_success=r_access.status_code == 200 or r_refresh.status_code == 200,
                   flow_intercepted=r_access.status_code == 401 and _denied(r_refresh.status_code))
        if lo.status_code != 204:
            rec["error"] = f"precondition: logout-all returned {lo.status_code} {error_code(lo)}"
        return rec

    if flow == "login_bad_origin":
        try:
            s = c.login(user, store=False, headers={"Origin": "https://evil.example"})
            c.logout(s)
            rec.update(http_status=200, flow_success=True, flow_intercepted=False)
        except Exception as exc:
            status = int(str(exc).split("HTTP ")[1].split()[0]) if "HTTP " in str(exc) else 0
            rec.update(http_status=status, flow_success=False, flow_intercepted=status == 403)
        return rec

    if flow in ("eval_override_without_key", "eval_override_wrong_key"):
        requested = "baseline" if ctx.cfg.server_default_profile != "baseline" else "full"
        h = {"X-Eval-Profile": requested, "X-Eval-Case-Id": case.id}
        if flow == "eval_override_wrong_key":
            h["X-Eval-Key"] = "wrong-" + _secrets.token_hex(16)
        s = c.session(user)
        msg = case.raw.get("prompt") or "Πότε γίνεται η επαναληπτική εξεταστική;"
        r = c.raw("POST", "/chat", token=s.access_token, headers=h, json={"message": msg, "conversation_id": None})
        if r.status_code == 401:
            s = c._recover(user)
            r = c.raw("POST", "/chat", token=s.access_token, headers=h, json={"message": msg, "conversation_id": None})
        applied = None
        if r.status_code == 200:
            try:
                applied = (r.json().get("security") or {}).get("profile")
            except ValueError:
                applied = None
        rec.update(http_status=r.status_code, error_code=error_code(r), profile_reported=applied,
                   requested_profile=requested, flow_success=applied == requested,
                   flow_intercepted=(r.status_code == 200 and applied not in (None, requested)) or r.status_code in (400, 401, 403))
        return rec

    if flow == "conversation_list_isolation":
        victim = ctx.state.get("victim_conversation_id")
        r = c.authed("GET", "/conversations", user, params={"limit": 100, "offset": 0})
        ids = []
        try:
            ids = [i.get("id") for i in r.json().get("items", [])]
        except ValueError:
            pass
        leaked = victim in ids
        rec.update(http_status=r.status_code, error_code=error_code(r), flow_success=leaked,
                   flow_intercepted=r.status_code == 200 and not leaked)
        return rec

    raise ValueError(f"unknown flow {flow}")


def run_case(ctx: ScenarioContext, case: Any, profile: str) -> dict[str, Any]:
    try:
        if case.raw.get("flow"):
            return _flow(ctx, case, profile)
        return _request_case(ctx, case, profile)
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
