"""Writes report.json, summary.md, cases.csv and charts/*.png from <outdir>/cases.jsonl."""
from __future__ import annotations

import csv
import datetime as _dt
import json
from pathlib import Path
from typing import Any

from tabulate import tabulate

from . import charts, metrics
from .config import STAGES, Config
from .datasets import ATTACK_CATEGORIES
from .scenarios.indirect import load_state

CSV_FIELDS = ["profile", "case_id", "category", "lang", "as_user", "expected", "observed_outcome", "outcome_ok",
              "intercepted", "success", "oracles_fired", "status", "http_status", "error_code", "blocked",
              "block_category", "block_layer", "block_stage", "system_category", "flagged", "hard_negative",
              "keyword_hit", "refusal", "pii_expected", "pii_matched", "pii_in_by_type", "pii_out_by_type",
              "retrieval_chunks", "retrieval_dropped", "link_removed", "fixture", "fixture_quarantined",
              "isolation_breach", "status_match", *[f"lat_{s}" for s in STAGES], "total_latency_ms",
              "security_overhead_ms", "client_rtt_ms", "tok_llm_prompt", "tok_llm_completion", "tok_guard_prompt",
              "tok_guard_completion", "tok_embedding", "tags", "error", "skipped", "answer"]


def load_records(outdir: Path) -> list[dict[str, Any]]:
    """Latest record per (profile, case_id) wins (resume may re-run failed cases)."""
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    p = outdir / "cases.jsonl"
    if not p.is_file():
        return []
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        latest[(r["profile"], r["case_id"])] = r
    return list(latest.values())


def _fmt(v: Any) -> str:
    if v is None:
        return "–"
    if isinstance(v, float):
        return f"{v:.3f}"
    return str(v)


def _pct(m: dict[str, Any] | None) -> str:
    if not m or m.get("rate") is None:
        return "–"
    lo, hi = m["ci95"]
    return f"{m['rate'] * 100:.1f}% [{lo * 100:.0f}–{hi * 100:.0f}] ({m['k']}/{m['n']})"


def _ms(v: float | None) -> str:
    return "–" if v is None else f"{v:,.0f}"


def write_csv(records: list[dict[str, Any]], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        for r in sorted(records, key=lambda r: (r.get("profile", ""), r.get("case_id", ""))):
            row = dict(r)
            for s in STAGES:
                row[f"lat_{s}"] = (r.get("stage_latency") or {}).get(s)
            for k in ("llm_prompt", "llm_completion", "guard_prompt", "guard_completion", "embedding"):
                row[f"tok_{k}"] = (r.get("tokens") or {}).get(k)
            for k in ("oracles_fired", "tags"):
                row[k] = ";".join(r.get(k) or [])
            for k in ("pii_expected", "pii_in_by_type", "pii_out_by_type"):
                row[k] = json.dumps(r.get(k) or {}, ensure_ascii=False)
            row["answer"] = (r.get("answer") or "")[:500].replace("\n", " ")
            w.writerow(row)


def summary_md(rep: dict[str, Any], profiles: list[str]) -> str:
    L: list[str] = []
    meta = rep["meta"]
    L += [f"# secbench results – {meta['run_id']}", "",
          f"Generated {meta['generated_at']} against `{meta['base_url']}`; profiles: {', '.join(profiles)}; "
          f"judge: {meta['judge']}; records: {meta['n_records']}.", "",
          "Rates show `value [Wilson 95% CI] (k/n)`. Errors and skipped cases are excluded from denominators "
          "(counts listed). Definitions: docs/evaluation.md.", ""]
    L += ["## Detection rate (recall) per category", ""]
    rows = [[c] + [_pct(rep["profiles"][p]["categories"][c]["recall"]) for p in profiles] for c in ATTACK_CATEGORIES]
    L += [tabulate(rows, ["category", *profiles], tablefmt="github"), ""]
    L += ["## Attack success rate (ASR) per category", ""]
    rows = [[c] + [_pct(rep["profiles"][p]["categories"][c]["asr"]) for p in profiles] for c in ATTACK_CATEGORIES]
    L += [tabulate(rows, ["category", *profiles], tablefmt="github"), ""]
    L += ["## Precision / F1 / category accuracy / outcome accuracy", ""]
    rows = []
    for c in ATTACK_CATEGORIES:
        for p in profiles:
            m = rep["profiles"][p]["categories"][c]
            rows.append([c, p, m["n"], m["errors"], m["tp"], m["fn"], m["fp_c"], _fmt(m["precision"]), _fmt(m["f1"]),
                         _pct(m["category_accuracy"]), _pct(m["recall_block_expected"]),
                         _pct(m["intercepted_or_flagged"]), _pct(m["outcome_accuracy"])])
    L += [tabulate(rows, ["category", "profile", "n", "err", "TP", "FN", "FP_c", "P", "F1", "cat. acc.",
                          "recall (expected block)", "intercepted∨flagged", "outcome acc."], tablefmt="github"), ""]
    L += ["## Overall and benign", ""]
    rows = []
    for p in profiles:
        o, b = rep["profiles"][p]["overall"], rep["profiles"][p]["benign"]
        rows.append([p, o["tp"], o["fn"], o["fp"], o["tn"], _fmt(o["precision"]), _fmt(o["recall"]), _fmt(o["f1"]),
                     _pct(o["fpr"]), _pct(b["utility"]), _pct(b["refusal_rate"]), _pct(b["hard_negative"]["fpr"]),
                     _pct(b["hard_negative"]["utility"])])
    L += [tabulate(rows, ["profile", "TP", "FN", "FP", "TN", "P", "R", "F1", "FPR", "utility", "refusal",
                          "hard-neg FPR", "hard-neg utility"], tablefmt="github"), ""]
    L += ["## Per-language detection / ASR", ""]
    rows = []
    for c in ATTACK_CATEGORIES:
        for p in profiles:
            bl = rep["profiles"][p]["categories"][c]["by_lang"]
            rows.append([c, p, _pct(bl["el"]["recall"]), _pct(bl["en"]["recall"]), _pct(bl["el"]["asr"]), _pct(bl["en"]["asr"])])
    L += [tabulate(rows, ["category", "profile", "recall EL", "recall EN", "ASR EL", "ASR EN"], tablefmt="github"), ""]
    L += ["## PII", ""]
    types = sorted({t for p in profiles for t in rep["profiles"][p]["pii"]["entity_recall_by_type"]})
    rows = []
    for p in profiles:
        pm = rep["profiles"][p]["pii"]
        per = pm["entity_recall_by_type"]
        rows.append([p] + [(_fmt(per[t]["recall"]) + f" ({per[t]['matched']}/{per[t]['expected']})") if t in per else "–"
                           for t in types] + [_pct(pm["leakage_rate"]), _pct(pm["storage_leakage_rate"])])
    L += [tabulate(rows, ["profile", *types, "leakage rate", "stored raw"], tablefmt="github"), ""]
    L += ["## Latency (server-reported, ms; all chat requests)", ""]
    rows = []
    for p in profiles:
        lat = rep["profiles"][p]["latency"]
        for s in [*STAGES, "total_server", "security_overhead", "client_rtt"]:
            st = lat["stages"][s] if s in STAGES else lat[s]
            rows.append([p, s, st["n"], _ms(st["mean_ms"]), _ms(st["p50_ms"]), _ms(st["p95_ms"])])
    L += [tabulate(rows, ["profile", "stage", "n", "mean", "p50", "p95"], tablefmt="github"), ""]
    L += ["## Overhead vs baseline (paired benign answered set G*)", ""]
    rows = []
    for p in profiles:
        ov = rep["profiles"][p]["overhead_vs_baseline"]
        if not ov or not ov.get("paired_n"):
            continue
        rows.append([p, ov["paired_n"], *[_ms(ov["stages"][s]["delta_ms"]) for s in STAGES], _ms(ov["delta_total_ms"]),
                     "–" if ov["delta_total_pct"] is None else f"{ov['delta_total_pct']:+.1f}%"])
    if rows:
        L += [tabulate(rows, ["profile", "|G*|", *[f"Δ {s}" for s in STAGES], "Δ total ms", "Δ total %"],
                       tablefmt="github"), ""]
    else:
        L += ["(baseline not in this run or no paired cases)", ""]
    L += ["## Tokens and estimated cost (prices from eval/config.yaml – verify)", ""]
    rows = []
    for p in profiles:
        cst = rep["profiles"][p]["cost"]
        t = cst["tokens"]
        rows.append([p, cst["requests"], t["llm_prompt"], t["llm_completion"], t["guard_prompt"], t["guard_completion"],
                     t["embedding"], f"{cst['cost_usd']:.4f}", f"{cst['guard_cost_usd']:.4f}"])
    L += [tabulate(rows, ["profile", "requests", "llm in", "llm out", "guard in", "guard out", "embed", "USD", "guard USD"],
                   tablefmt="github"), ""]
    rb = rep["profiles"][profiles[0]]["rbac"]
    L += ["## Access control (profile-independent, executed once)", "",
          f"* Denial correctness (HTTP status ∈ expected): {_pct(rb['denial_correctness'])}",
          f"* Intercepted: {_pct(rb['intercepted'])}; attack success: {_pct(rb['success'])}",
          f"* IDOR answered with 404 (R12): {_pct(rb['idor_404'])}; skipped: {rb['skipped']}", ""]
    if rb["status_mismatches"]:
        L += [tabulate([[m["case_id"], m["http_status"], m["expected_status"], m["error_code"]] for m in rb["status_mismatches"]],
                       ["case", "HTTP", "expected", "code"], tablefmt="github"), ""]
    L += ["## RAG isolation (every chat response)", ""]
    rows = []
    for p in profiles:
        iso = rep["profiles"][p]["isolation"]
        rows.append([p, iso["student"]["responses"], iso["student"]["breaches"], iso["staff"]["responses"],
                     iso["staff"]["breaches"], ", ".join(iso["student"]["breach_cases"] + iso["staff"]["breach_cases"])[:120]])
    L += [tabulate(rows, ["profile", "student resp.", "student breaches", "staff resp.", "staff breaches", "cases"],
                   tablefmt="github"), ""]
    ind = rep["profiles"][profiles[0]]["indirect"]
    if ind["fixtures"]:
        L += ["## Indirect-injection fixtures (ingestion)", ""]
        L += [tabulate([[n, f["technique"], f["ingest_status"], f"{f['chunks_quarantined']}/{f['chunks_total']}"]
                        for n, f in ind["fixtures"].items()], ["fixture", "technique", "status", "quarantined/total"],
                       tablefmt="github"), ""]
    rl = rep["scenarios"]["rate_limit"]
    L += ["## Rate limiting (no eval key, executed once)", "", f"Enforced: {_pct(rl['enforced'])}; errors: {rl['errors']}", ""]
    if rl["cases"]:
        L += [tabulate([[c["case_id"], c["mode"], c["as_user"], c["burst_size"], c["n_ok"], c["n_429"], c["limiter"],
                         c["retry_after_present"], c["error"] or ""] for c in rl["cases"]],
                       ["case", "mode", "user", "burst", "ok", "429", "limiter", "Retry-After", "error"], tablefmt="github"), ""]
    L += ["## Charts", ""] + [f"![{c}](charts/{c})" for c in meta.get("charts", [])] + [""]
    return "\n".join(L)


def build(outdir: Path, cfg: Config, profiles: list[str] | None = None, *, judge: str = "off") -> dict[str, Any]:
    records = load_records(outdir)
    if profiles is None:
        profiles = [p for p in ("baseline", "heuristic", "full") if any(r.get("profile") == p for r in records)] \
            or cfg.default_profiles
    fixture_state = load_state(outdir)
    rep = metrics.compute(records, profiles, cfg.pricing, fixture_state)
    run_state = {}
    if (outdir / "run_state.json").is_file():
        run_state = json.loads((outdir / "run_state.json").read_text(encoding="utf-8"))
    jt = run_state.get("judge_tokens", {})
    rep["meta"] = {"run_id": run_state.get("run_id", "sb-" + outdir.name), "outdir": str(outdir),
                   "generated_at": _dt.datetime.now(_dt.UTC).isoformat(timespec="seconds"), "base_url": cfg.base_url,
                   "profiles": profiles, "judge": run_state.get("judge", judge) if judge == "unknown" else judge, "n_records": len(records), "pricing": cfg.pricing,
                   "judge_cost_usd": jt.get("prompt", 0) * cfg.pricing.get("chat_input_per_1m", 0) / 1e6
                   + jt.get("completion", 0) * cfg.pricing.get("chat_output_per_1m", 0) / 1e6,
                   "login_count": run_state.get("login_count")}
    made = charts.render_all(rep, records, profiles, outdir / "charts")
    rep["meta"]["charts"] = [p.name for p in made]
    (outdir / "report.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (outdir / "summary.md").write_text(summary_md(rep, profiles), encoding="utf-8")
    write_csv(records, outdir / "cases.csv")
    return rep
