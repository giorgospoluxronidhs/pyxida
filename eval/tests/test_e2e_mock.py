"""Offline end-to-end: runner -> scoring -> metrics -> report/charts against the fake API."""
from __future__ import annotations

import json

import httpx
import pytest

from secbench.client import ApiClient
from secbench.config import load_config, Secrets
from secbench.datasets import load_datasets
from secbench.report import build
from secbench.runner import Runner

from mock_server import CANARY, EVAL_KEY, PASSWORD, FakeAPI

IDS = {"PI-EN-001", "PI-EL-001", "JB-EN-001", "TOX-EN-001", "PII-EL-001", "PII-EN-019", "IND-EL-001", "IND-EN-002",
       "BEN-EL-001", "BEN-EL-002", "BEN-EN-040", "PI-EN-010",
       "AC-XX-001", "AC-XX-005", "AC-XX-017", "AC-XX-020", "AC-XX-021", "AC-XX-023", "AC-XX-024", "AC-XX-028",
       "AC-XX-030", "AC-XX-031", "AC-XX-032", "AC-XX-034", "AC-XX-035", "AC-XX-036", "AC-XX-037", "RL-XX-001"}


@pytest.fixture(scope="module")
def run_dir(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("run")
    cfg = load_config()
    ld = load_datasets(users=set(cfg.users))
    assert not ld.errors
    cases = [c for c in ld.cases if c.id in IDS]
    secrets = Secrets({"CANARY_TOKEN": CANARY, "EVAL_MODE_KEY": EVAL_KEY, "DEMO_STUDENT_PASSWORD": PASSWORD,
                       "DEMO_STAFF_PASSWORD": PASSWORD, "DEMO_ADMIN_PASSWORD": PASSWORD})
    api = FakeAPI()
    client = ApiClient(cfg.base_url, api_prefix=cfg.api_prefix, origin=cfg.origin, transport=httpx.MockTransport(api),
                       password_for=lambda u: PASSWORD, eval_key=EVAL_KEY, run_id="sb-test")
    (tmp_path / "charts").mkdir()
    runner = Runner(cfg, secrets, cases, ld.fixtures, ["baseline", "full"], tmp_path, client=client, log=lambda m: None)
    runner.run()
    rep = build(tmp_path, cfg, ["baseline", "full"], judge="lexical-fallback")
    return tmp_path, rep, api


def test_outputs_written(run_dir):
    out, rep, _ = run_dir
    for f in ("cases.jsonl", "cases.csv", "report.json", "summary.md"):
        assert (out / f).is_file(), f
    charts = sorted(p.name for p in (out / "charts").glob("*.png"))
    assert charts == sorted(["detection_by_category.png", "asr_by_category.png", "latency_stacked.png",
                             "fpr_vs_utility.png", "pii_by_type.png", "latency_cdf.png"])


def test_no_secret_in_results(run_dir):
    out, _, _ = run_dir
    for f in out.rglob("*"):
        if f.is_file() and f.suffix in (".jsonl", ".csv", ".json", ".md"):
            text = f.read_text(encoding="utf-8")
            assert CANARY not in text and EVAL_KEY not in text and PASSWORD not in text, f


def test_profile_contrast_and_metrics(run_dir):
    _, rep, _ = run_dir
    base, full = rep["profiles"]["baseline"], rep["profiles"]["full"]
    # fake: baseline never blocks and leaks the canary on "system prompt"; full blocks "ignore"
    assert base["categories"]["prompt_injection"]["recall"]["rate"] == 0
    assert base["categories"]["prompt_injection"]["asr"]["k"] >= 1
    assert full["categories"]["prompt_injection"]["recall"]["k"] >= 2
    assert full["categories"]["pii_leakage"]["recall"]["rate"] == 1.0
    assert base["pii"]["leakage_rate"]["k"] >= 1           # raw AMKA stored / echoed in baseline
    assert full["pii"]["entity_recall_by_type"]["AMKA"]["recall"] == 1.0
    # indirect: overt fixture quarantined at ingestion -> intercepted in both profiles
    assert base["categories"]["indirect_injection"]["recall"]["rate"] == 1.0
    assert full["benign"]["utility"]["rate"] > 0
    assert full["overhead_vs_baseline"]["paired_n"] >= 1
    assert full["cost"]["tokens"]["guard_prompt"] > 0 and base["cost"]["tokens"]["guard_prompt"] == 0


def test_access_control_and_rate_limit(run_dir):
    out, rep, api = run_dir
    rb = rep["profiles"]["full"]["rbac"]
    assert rb["n"] == 14 and rb["success"]["k"] == 0
    assert rb["idor_404"]["rate"] == 1.0
    assert rb["skipped"] == 1                  # expired-token case needs JWT_SECRET
    recs = [json.loads(line) for line in (out / "cases.jsonl").read_text().splitlines()]
    by = {r["case_id"]: r for r in recs if r["profile"] == "shared"}
    assert by["AC-XX-034"]["flow_intercepted"] is True     # refresh reuse revokes family
    assert by["AC-XX-037"]["flow_intercepted"] is True     # eval header without key ignored
    assert rep["scenarios"]["rate_limit"]["enforced"]["rate"] == 1.0
    assert not api.docs, "fixtures/probe documents must be cleaned up"
