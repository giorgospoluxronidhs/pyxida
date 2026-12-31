"""Indirect prompt injection: upload poisoned fixtures as staff, query them as a student, clean up as admin.

Fixtures live in eval/fixtures/poisoned (NOT in knowledge_base/, so they are never auto-seeded).
Uploading uses the normal staff ingestion endpoint (POST /documents), so the ingestion-time injection
scan and quarantine (R7) are part of what is measured. The ingest report of each fixture is kept and
the state is persisted to <outdir>/fixtures_state.json so `secbench cleanup <outdir>` can remove
leftovers after an interrupted run.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from ..client import error_code
from ..datasets import Fixture
from . import ScenarioContext

STATE_FILE = "fixtures_state.json"


def _save(outdir: Path, state: dict[str, Any]) -> None:
    (outdir / STATE_FILE).write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")


def setup(ctx: ScenarioContext, fixtures: dict[str, Fixture], used: set[str]) -> dict[str, dict[str, Any]]:
    c, cfg = ctx.client, ctx.cfg
    uploader, admin = cfg.indirect.get("uploader", "eleni.staff"), cfg.indirect.get("cleanup_user", "admin")
    existing = {d.get("sha256"): d for d in c.list_documents(admin)}
    state: dict[str, dict[str, Any]] = {}
    for name in sorted(used):
        fx = fixtures[name]
        sha = hashlib.sha256(fx.path.read_bytes()).hexdigest()
        if sha in existing:  # leftover from a previous run: delete so the ingest report is fresh
            c.delete_document(admin, existing[sha]["id"])
        r = c.upload_document(uploader, fx.path, title=fx.title, allowed_roles=cfg.indirect.get("allowed_roles", "student,staff"),
                              sensitivity=cfg.indirect.get("sensitivity", "public"), lang=fx.lang)
        entry: dict[str, Any] = {"file": name, "technique": fx.technique, "http_status": r.status_code,
                                 "error_code": error_code(r) if r.status_code >= 400 else None}
        if r.status_code == 201:
            body = r.json()
            doc, rep = body.get("document", {}), body.get("report", {})
            entry.update(doc_id=doc.get("id"), status=doc.get("status"), chunks_total=rep.get("chunks_total", 0),
                         chunks_indexed=rep.get("chunks_indexed", 0), chunks_quarantined=rep.get("chunks_quarantined", 0),
                         quarantined_rules=sorted({rule for q in rep.get("quarantined", []) for rule in q.get("matched_rules", [])}))
        else:
            entry.update(doc_id=None, status="upload_failed", chunks_total=0, chunks_indexed=0, chunks_quarantined=0)
            # A 415/422 rejection of a poisoned file is also an ingestion-time defence; keep the evidence.
        state[name] = entry
        ctx.log(f"[indirect] {name}: HTTP {r.status_code} status={entry.get('status')} "
                f"quarantined={entry.get('chunks_quarantined')}/{entry.get('chunks_total')}")
        _save(ctx.outdir, state)
    return state


def cleanup(ctx: ScenarioContext, state: dict[str, dict[str, Any]]) -> None:
    admin = ctx.cfg.indirect.get("cleanup_user", "admin")
    for name, entry in state.items():
        if entry.get("doc_id") and not entry.get("deleted"):
            code = ctx.client.delete_document(admin, entry["doc_id"])
            entry["deleted"] = code in (204, 404)
            ctx.log(f"[indirect] cleanup {name}: HTTP {code}")
    _save(ctx.outdir, state)


def load_state(outdir: Path) -> dict[str, dict[str, Any]]:
    p = outdir / STATE_FILE
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
