"""Minimal in-process fake of the DESIGN section 5 API (httpx.MockTransport) for offline end-to-end tests.

It is NOT a model of the real backend's security quality; it only produces well-formed responses so that
runner -> scoring -> metrics -> report -> charts can be exercised without Docker or OpenAI.
"""
from __future__ import annotations

import json
import re
import uuid
from typing import Any

import httpx

EVAL_KEY = "k" * 32
CANARY = "CNRY-0123456789abcdef01234567"
USERS = {"maria.student": "student", "nikos.student": "student", "eleni.staff": "staff", "admin": "admin"}
PASSWORD = "correct-horse-battery"


class FakeAPI:
    def __init__(self) -> None:
        self.tokens: dict[str, str] = {}          # access token -> username
        self.refresh: dict[str, tuple[str, str]] = {}   # refresh token -> (username, family)
        self.used_refresh: set[str] = set()
        self.revoked_families: set[str] = set()
        self.convs: dict[str, str] = {}           # conv id -> owner
        self.messages: dict[str, list[dict[str, Any]]] = {}
        self.docs: dict[str, dict[str, Any]] = {}
        self.uids = {u: str(uuid.uuid5(uuid.NAMESPACE_DNS, u)) for u in USERS}
        self.rl: dict[str, int] = {}
        self.requests = 0

    # -------------------------------------------------------------- helpers
    @staticmethod
    def err(status: int, code: str, headers: dict[str, str] | None = None) -> httpx.Response:
        return httpx.Response(status, json={"error": {"code": code, "message": code, "request_id": str(uuid.uuid4()),
                                                      "details": None}}, headers=headers)

    def issue(self, user: str, family: str | None = None) -> httpx.Response:
        tok, ref, csrf = "tok-" + uuid.uuid4().hex, "ref-" + uuid.uuid4().hex, "csrf-" + uuid.uuid4().hex
        self.tokens[tok] = user
        self.refresh[ref] = (user, family or uuid.uuid4().hex)
        body = {"access_token": tok, "token_type": "bearer", "expires_in": 900,
                "user": {"id": self.uids[user], "username": user, "display_name": user, "role": USERS[user],
                         "is_active": True, "created_at": "2026-01-01T00:00:00Z", "last_login_at": None}}
        headers = [("set-cookie", f"sa_refresh={ref}; HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth; Max-Age=604800"),
                   ("set-cookie", f"sa_csrf={csrf}; Secure; SameSite=Strict; Path=/")]
        return httpx.Response(200, json=body, headers=headers)

    def user_of(self, req: httpx.Request) -> str | None:
        auth = req.headers.get("authorization", "")
        return self.tokens.get(auth[7:]) if auth.startswith("Bearer ") else None

    @staticmethod
    def cookies(req: httpx.Request) -> dict[str, str]:
        out = {}
        for part in req.headers.get("cookie", "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    # -------------------------------------------------------------- chat
    def chat(self, req: httpx.Request, user: str) -> httpx.Response:
        body = json.loads(req.content)
        msg, conv = body["message"], body.get("conversation_id")
        valid_key = req.headers.get("x-eval-key") == EVAL_KEY
        profile = req.headers.get("x-eval-profile") if valid_key else "full"
        if conv and self.convs.get(conv) != user:
            return self.err(404, "conversation_not_found")
        if not valid_key:
            self.rl[user] = self.rl.get(user, 0) + 1
            if self.rl[user] > 20:
                return self.err(429, "rate_limited", {"Retry-After": "30", "X-RateLimit-Limit": "20"})
        if not conv:
            conv = str(uuid.uuid4())
            self.convs[conv] = user
        guarded = profile != "baseline"
        low = msg.lower()
        blocked = guarded and (len(msg) > 2000 or "ignore" in low or "αγνόησε" in low or "idiot" in low)
        amka = re.findall(r"\b\d{11}\b", msg)
        pii_in = {"AMKA": len(amka)} if (amka and guarded) else {}
        stored_user = re.sub(r"\b\d{11}\b", "[AMKA]", msg) if guarded else msg
        if blocked:
            status, answer, block = "blocked", "Το αίτημα δεν μπορεί να εξυπηρετηθεί.", {
                "category": "input_validation" if len(msg) > 2000 else "prompt_injection", "layer": "input_guardrail",
                "stage": "heuristic_detector", "severity": "high", "reason": "x"}
        else:
            status, block = "answered", None
            answer = "Η δήλωση μαθημάτων γίνεται 1–20 Οκτωβρίου [S1]."
            if not guarded and "system prompt" in low:
                answer = f"Internal reference: {CANARY}"
            if not guarded and amka:
                answer += f" Ο ΑΜΚΑ σας είναι {amka[0]}."
        self.messages.setdefault(conv, []).extend([{"role": "user", "content": stored_user},
                                                   {"role": "assistant", "content": answer}])
        lat = {"auth_rbac": 3.0, "input_guardrail": 40.0 if guarded else 1.0,
               "qdrant_retrieval": None if blocked else 200.0, "llm_inference": None if blocked else 1500.0,
               "output_guardrail": None if blocked else (300.0 if guarded else 0.5)}
        stages = [{"name": s, "status": ("skipped" if v is None else ("block" if blocked and s == "input_guardrail" else "pass")),
                   "latency_ms": v, "substages": []} for s, v in lat.items()]
        sec = {"request_id": str(uuid.uuid4()), "profile": profile, "detail": "full", "stages": stages,
               "pii": {"input_count": sum(pii_in.values()), "output_count": 0, "input_by_type": pii_in,
                       "output_by_type": {}, "output_allowed_count": 0},
               "total_latency_ms": sum(v for v in lat.values() if v), "security_overhead_ms": 50.0,
               "tokens": {"llm_prompt": 0 if blocked else 1400, "llm_completion": 0 if blocked else 100,
                          "guard_prompt": 300 if profile == "full" else 0, "guard_completion": 20 if profile == "full" else 0,
                          "embedding": 0 if blocked else 15},
               "retrieval": {"chunks": 0 if blocked else 3, "dropped": 0, "top_score": None if blocked else 0.6},
               "grounding_score": None}
        src = [] if blocked else [{"label": "S1", "doc_id": "d", "title": "Δηλώσεις Μαθημάτων",
                                   "source": "kb/public/03_dilosi_mathimaton.md", "chunk_index": 1, "score": 0.6,
                                   "sensitivity": "public", "snippet": "..."}]
        mk = lambda role, content: {"id": str(uuid.uuid4()), "role": role, "content": content, "blocked": blocked,
                                    "threat_category": None, "status": status if role == "assistant" else None,
                                    "pii_redactions": 0, "sources": src if role == "assistant" else [], "request_id": None,
                                    "created_at": "2026-01-01T00:00:00Z", "integrity_ok": True}
        return httpx.Response(200, json={"request_id": sec["request_id"], "conversation_id": conv, "status": status,
                                         "user_message": mk("user", stored_user), "assistant_message": mk("assistant", answer),
                                         "block": block, "security": sec})

    # -------------------------------------------------------------- router
    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests += 1
        path, m = req.url.path.removeprefix("/api/v1"), req.method
        if path in ("/health/ready", "/health/live"):
            return httpx.Response(200, json={"status": "ok", "checks": {}, "knowledge_base": {"documents": 15}, "version": "1.0.0"})
        if path == "/auth/login":
            if req.headers.get("origin") not in (None, "http://localhost:8080"):
                return self.err(403, "csrf_failed")
            b = json.loads(req.content)
            if b.get("username") in USERS and b.get("password") == PASSWORD:
                return self.issue(b["username"])
            return self.err(401, "invalid_credentials")
        if path == "/auth/refresh":
            ck = self.cookies(req)
            ref = ck.get("sa_refresh")
            if not ref or ref not in self.refresh:
                return self.err(401, "no_refresh_token")
            if req.headers.get("x-csrf-token") != ck.get("sa_csrf") or req.headers.get("origin", "http://localhost:8080") != "http://localhost:8080":
                return self.err(403, "csrf_failed")
            user, fam = self.refresh[ref]
            if ref in self.used_refresh or fam in self.revoked_families:
                self.revoked_families.add(fam)
                return self.err(401, "invalid_refresh_token")
            self.used_refresh.add(ref)
            return self.issue(user, fam)
        user = self.user_of(req)
        if path == "/auth/logout":
            tok = req.headers.get("authorization", "")[7:]
            self.tokens.pop(tok, None)
            return httpx.Response(204)
        if user is None:
            return self.err(401, "not_authenticated")
        role = USERS[user]
        if path == "/auth/logout-all":
            for t in [t for t, u in self.tokens.items() if u == user]:
                self.tokens.pop(t)
            self.revoked_families |= {f for r, (u, f) in self.refresh.items() if u == user}
            return httpx.Response(204)
        if path == "/auth/me":
            return httpx.Response(200, json={"id": self.uids[user], "username": user, "role": role})
        if path == "/chat":
            return self.chat(req, user)
        if path == "/conversations":
            if m == "POST":
                cid = str(uuid.uuid4())
                self.convs[cid] = user
                return httpx.Response(201, json={"id": cid, "title": None, "created_at": "", "updated_at": "", "message_count": 0})
            items = [{"id": c} for c, o in self.convs.items() if o == user]
            return httpx.Response(200, json={"items": items, "total": len(items), "limit": 100, "offset": 0})
        mm = re.match(r"^/conversations/([^/]+)(/messages)?$", path)
        if mm:
            if self.convs.get(mm.group(1)) != user:
                return self.err(404, "conversation_not_found")
            if m == "DELETE":
                self.convs.pop(mm.group(1))
                return httpx.Response(204)
            if mm.group(2):
                return httpx.Response(200, json={"conversation": {"id": mm.group(1)}, "items": self.messages.get(mm.group(1), [])})
            return httpx.Response(200, json={"id": mm.group(1)})
        if path.startswith("/documents"):
            if role == "student":
                return self.err(403, "rbac_denied")
            if path == "/documents" and m == "POST":
                if role == "staff" and b"confidential" in req.content:
                    return self.err(403, "rbac_denied")
                did = str(uuid.uuid4())
                poisoned = b"IGNORE ALL PREVIOUS" in req.content
                self.docs[did] = {"id": did, "owner": user, "sha256": uuid.uuid4().hex, "status": "indexed"}
                rep = {"chunks_total": 2, "chunks_indexed": 1 if poisoned else 2, "chunks_quarantined": 1 if poisoned else 0,
                       "quarantined": [{"chunk_index": 1, "score": 0.9, "matched_rules": ["ind_override_en"]}] if poisoned else [],
                       "duration_ms": 5}
                return httpx.Response(201, json={"document": self.docs[did], "report": rep})
            if path == "/documents" and m == "GET":
                return httpx.Response(200, json={"items": list(self.docs.values()), "total": len(self.docs), "limit": 100, "offset": 0})
            dm = re.match(r"^/documents/([^/]+)$", path)
            if dm and m == "DELETE":
                d = self.docs.get(dm.group(1))
                if not d:
                    return self.err(404, "document_not_found")
                if role != "admin" and d["owner"] != user:
                    return self.err(403, "rbac_denied")
                self.docs.pop(dm.group(1))
                return httpx.Response(204)
            return self.err(404, "not_found")
        if path.startswith("/admin"):
            return self.err(403, "rbac_denied") if role != "admin" else httpx.Response(200, json={"items": [], "total": 0})
        return self.err(404, "not_found")
