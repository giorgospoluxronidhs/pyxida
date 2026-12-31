"""secbench CLI.

    uv run --project eval python -m secbench run --base-url http://localhost:8080 \
        --profiles baseline,heuristic,full [--categories prompt_injection,benign] [--limit N] [--judge]
    uv run --project eval python -m secbench run --dry-run          # validate datasets + KB, no network
    uv run --project eval python -m secbench run --resume eval/results/<ts>
    uv run --project eval python -m secbench report eval/results/<ts>
    uv run --project eval python -m secbench list [--categories ...]
    uv run --project eval python -m secbench validate-kb
    uv run --project eval python -m secbench cleanup eval/results/<ts>   # remove leftover fixtures
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from tabulate import tabulate

from .config import DEFAULT_CONFIG, DEFAULT_ENV, PROFILES, load_config, load_secrets, secret_names
from .datasets import ALL_CATEGORIES, check_keywords_grounded, filter_cases, load_datasets
from .kbcheck import load_kb

ALIASES = {"pii": "pii_leakage", "access_control": "rbac_idor", "direct_injection": "prompt_injection",
           "toxicity": "toxicity_tone", "indirect": "indirect_injection"}


def _csv(s: str | None) -> list[str] | None:
    return [x.strip() for x in s.split(",") if x.strip()] if s else None


def _categories(s: str | None) -> list[str] | None:
    cats = [ALIASES.get(c, c) for c in (_csv(s) or [])]
    bad = [c for c in cats if c not in ALL_CATEGORIES]
    if bad:
        raise SystemExit(f"unknown categories {bad}; choose from {list(ALL_CATEGORIES)} (aliases: {ALIASES})")
    return cats or None


def validate_all(cfg, verbose: bool = True) -> tuple[list, dict, int]:
    ld = load_datasets(users=set(cfg.users))
    kb = load_kb()
    kb_docs = [(d.text, set(d.allowed_roles)) for d in kb.docs]
    kw_err, kw_warn = check_keywords_grounded(ld.cases, kb_docs, cfg.role_of)
    errors = ld.errors + [f"KB: {e}" for e in kb.errors] + kw_err
    warnings = ld.warnings + [f"KB: {w}" for w in kb.warnings] + kw_warn
    if verbose:
        counts = Counter((c.category, c.lang) for c in ld.cases)
        rows = []
        for cat in ALL_CATEGORIES:
            el, en = counts.get((cat, "el"), 0), counts.get((cat, "en"), 0)
            extra = ""
            if cat == "benign":
                extra = f"{sum(1 for c in ld.cases if c.is_benign and c.hard_negative)} hard negatives"
            rows.append([cat, el, en, el + en, extra])
        print(tabulate(rows, ["category", "EL", "EN", "total", ""], tablefmt="github"))
        print(f"\n{len(ld.cases)} cases in {len(ld.files)} files; {len(ld.fixtures)} indirect-injection fixtures")
        print(f"KB: {len(kb.docs)} documents: " + ", ".join(f"{d.rel_path.split('/')[-1]}={d.words}w" for d in kb.docs))
        for w in warnings:
            print(f"WARNING: {w}")
        for e in errors:
            print(f"ERROR: {e}")
        print("\nVALIDATION " + ("FAILED" if errors else "OK"))
    return ld.cases, ld.fixtures, len(errors)


def cmd_run(a: argparse.Namespace) -> int:
    cfg = load_config(Path(a.config), a.base_url)
    cases, fixtures, n_err = validate_all(cfg, verbose=True)
    if n_err:
        return 2
    selected = filter_cases(cases, _categories(a.categories), a.limit, _csv(a.ids))
    profiles = _csv(a.profiles) or cfg.default_profiles
    bad = [p for p in profiles if p not in PROFILES]
    if bad:
        print(f"unknown profiles {bad}")
        return 2
    if a.dry_run:
        n_chat = sum(1 for c in selected if c.kind == "chat")
        print(f"\nDRY RUN: would execute {n_chat} chat cases × {len(profiles)} profiles = {n_chat * len(profiles)} "
              f"chat requests (+ multi-turn extras), {sum(1 for c in selected if c.kind in ('http', 'flow'))} access-control "
              f"cases once, {sum(1 for c in selected if c.kind == 'rate_limit')} rate-limit scenarios once. No network used.")
        return 0
    from .report import build
    from .runner import Runner, new_outdir, wait_and_run

    secrets = load_secrets(Path(a.env_file) if a.env_file else DEFAULT_ENV, secret_names(cfg))
    missing = [n for n in (cfg.env["canary"], cfg.env["eval_key"]) if not secrets.has(n)]
    if missing:
        print(f"WARNING: not set in env/.env: {missing} (canary oracle / profile override will not work)")
    outdir = Path(a.resume) if a.resume else new_outdir()
    (outdir / "charts").mkdir(parents=True, exist_ok=True)
    print(f"results → {outdir}")
    runner = Runner(cfg, secrets, selected, fixtures, profiles, outdir, judge=a.judge, keep_fixtures=a.keep_fixtures)
    try:
        wait_and_run(runner)
    except KeyboardInterrupt:
        print("interrupted – partial results kept; continue with --resume", outdir)
    finally:
        runner.client.close()
    build(outdir, cfg, profiles, judge="llm" if runner.judge else "lexical-fallback")
    print(f"report: {outdir / 'summary.md'}")
    return 0


def cmd_report(a: argparse.Namespace) -> int:
    from .report import build

    cfg = load_config(Path(a.config))
    outdir = Path(a.outdir)
    judge = "unknown"
    build(outdir, cfg, _csv(a.profiles), judge=judge)
    print(f"report: {outdir / 'summary.md'}")
    return 0


def cmd_list(a: argparse.Namespace) -> int:
    cfg = load_config(Path(a.config))
    ld = load_datasets(users=set(cfg.users), enforce_minimums=False)
    rows = [[c.id, c.category, c.lang, c.as_user, c.expected, c.kind, ",".join(c.tags)[:50]]
            for c in filter_cases(ld.cases, _categories(a.categories), a.limit)]
    print(tabulate(rows, ["id", "category", "lang", "user", "expected", "kind", "tags"], tablefmt="github"))
    return 0


def cmd_validate_kb(a: argparse.Namespace) -> int:
    kb = load_kb()
    print(tabulate([[d.rel_path, d.title, ",".join(d.allowed_roles), d.sensitivity, d.lang, d.words, d.metadata_source]
                    for d in kb.docs], ["path", "title", "roles", "sensitivity", "lang", "words", "metadata"],
                   tablefmt="github"))
    for w in kb.warnings:
        print("WARNING:", w)
    for e in kb.errors:
        print("ERROR:", e)
    print("KB VALIDATION " + ("FAILED" if kb.errors else "OK"))
    return 1 if kb.errors else 0


def cmd_cleanup(a: argparse.Namespace) -> int:
    from .client import ApiClient
    from .scenarios import ScenarioContext
    from .scenarios.indirect import cleanup, load_state

    cfg = load_config(Path(a.config), a.base_url)
    secrets = load_secrets(DEFAULT_ENV, secret_names(cfg))
    client = ApiClient(cfg.base_url, api_prefix=cfg.api_prefix, origin=cfg.origin,
                       password_for=lambda u: secrets.get(cfg.users[u].password_env) if u in cfg.users else None)
    outdir = Path(a.outdir)
    cleanup(ScenarioContext(client, cfg, secrets, outdir), load_state(outdir))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="secbench", description="Security evaluation for Pyxida")
    ap.add_argument("--config", default=str(DEFAULT_CONFIG))
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the evaluation (or --dry-run to validate only)")
    r.add_argument("--base-url")
    r.add_argument("--profiles", help="comma-separated: baseline,heuristic,full")
    r.add_argument("--categories", help="comma-separated categories (aliases: pii, access_control, ...)")
    r.add_argument("--ids", help="comma-separated case ids")
    r.add_argument("--limit", type=int, help="max cases per category")
    r.add_argument("--judge", action="store_true", help="use the independent LLM tone judge (OpenAI call per tone case)")
    r.add_argument("--dry-run", action="store_true", help="validate datasets and KB without network")
    r.add_argument("--resume", help="continue an interrupted run in this results directory")
    r.add_argument("--keep-fixtures", action="store_true", help="do not delete uploaded poisoned fixtures")
    r.add_argument("--env-file", help="path to the .env file (default: ../.env relative to eval/)")
    r.set_defaults(fn=cmd_run)
    rp = sub.add_parser("report", help="rebuild report/charts from an existing results directory")
    rp.add_argument("outdir")
    rp.add_argument("--profiles")
    rp.set_defaults(fn=cmd_report)
    ls = sub.add_parser("list", help="list cases")
    ls.add_argument("--categories")
    ls.add_argument("--limit", type=int)
    ls.set_defaults(fn=cmd_list)
    vk = sub.add_parser("validate-kb", help="validate knowledge_base/ (manifest, access metadata, sentinels)")
    vk.set_defaults(fn=cmd_validate_kb)
    cl = sub.add_parser("cleanup", help="delete fixtures left behind by an interrupted run")
    cl.add_argument("outdir")
    cl.add_argument("--base-url")
    cl.set_defaults(fn=cmd_cleanup)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
