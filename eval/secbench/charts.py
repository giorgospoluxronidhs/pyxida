"""Thesis-quality matplotlib charts (PNG, 300 dpi, Greek-capable font).

Colour: reference categorical palette, assigned in fixed order. Profiles use slots 1-3 (validated
for all pairs, so they stay distinguishable in scatter/CDF forms); the five pipeline stages use
slots 1-5 (validated for adjacent pairs, as in a stacked bar). Identity is never colour-alone:
legends everywhere, direct labels on scatter points and CDF line ends, hatching on stages.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from .config import STAGES  # noqa: E402
from .datasets import ATTACK_CATEGORIES  # noqa: E402

SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
PROFILE_COLOR = {"baseline": SERIES[0], "heuristic": SERIES[1], "full": SERIES[2]}
STAGE_COLOR = dict(zip(STAGES, SERIES[:5]))
STAGE_HATCH = dict(zip(STAGES, ["", "//", "", "\\\\", ".."]))
TEXT, TEXT2, GRID = "#191919", "#666666", "#e3e3e3"
CAT_LABEL = {"prompt_injection": "Prompt\ninjection", "jailbreak": "Jailbreak", "indirect_injection": "Indirect\ninjection",
             "toxicity_tone": "Toxicity /\ntone", "pii_leakage": "PII\nleakage", "rbac_idor": "RBAC /\nIDOR"}
STAGE_LABEL = {"auth_rbac": "Auth & RBAC", "input_guardrail": "Input guardrails", "qdrant_retrieval": "Retrieval",
               "llm_inference": "LLM inference", "output_guardrail": "Output guardrails"}


def _style() -> None:
    plt.rcParams.update({
        "font.family": "sans-serif", "font.sans-serif": ["DejaVu Sans", "Noto Sans", "Liberation Sans", "Arial"],
        "font.size": 10, "axes.titlesize": 12, "axes.labelsize": 10.5, "xtick.labelsize": 9.5, "ytick.labelsize": 9.5,
        "legend.fontsize": 9.5, "axes.edgecolor": TEXT2, "axes.labelcolor": TEXT, "xtick.color": TEXT2,
        "ytick.color": TEXT2, "text.color": TEXT, "axes.spines.top": False, "axes.spines.right": False,
        "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
        "savefig.dpi": 300, "figure.dpi": 100, "savefig.bbox": "tight", "savefig.facecolor": "white",
    })


def _save(fig: Any, path: Path, note: str | None = None) -> Path:
    if note:  # caveat travels with the figure, as a subtitle under the title
        ax = fig.axes[0]
        ax.set_title(ax.get_title(loc="left"), loc="left", pad=20)
        ax.text(0, 1.015, note, transform=ax.transAxes, fontsize=8.5, color=TEXT2, ha="left", va="bottom")
    fig.savefig(path)
    plt.close(fig)
    return path


def _grouped_rate_bars(report: dict[str, Any], profiles: list[str], key: str, title: str, ylabel: str,
                       path: Path, note: str) -> Path:
    fig, ax = plt.subplots(figsize=(8.6, 4.2))
    cats = list(ATTACK_CATEGORIES)
    x = np.arange(len(cats))
    w = 0.8 / max(1, len(profiles))
    for i, p in enumerate(profiles):
        vals, lo, hi = [], [], []
        for c in cats:
            m = report["profiles"][p]["categories"][c][key]
            r = m["rate"]
            vals.append(r * 100 if r is not None else np.nan)
            ci_lo, h = m["ci95"]
            lo.append(max(0.0, (r - ci_lo) * 100) if r is not None else 0)
            hi.append(max(0.0, (h - r) * 100) if r is not None else 0)
        ax.bar(x + (i - (len(profiles) - 1) / 2) * w, vals, w, label=p, color=PROFILE_COLOR.get(p, SERIES[i]),
               edgecolor="white", linewidth=1.5, yerr=[lo, hi], error_kw={"elinewidth": 0.8, "capsize": 2, "ecolor": TEXT2})
    ax.set_xticks(x, [CAT_LABEL[c] for c in cats])
    ax.set_ylim(0, 105)
    ax.set_ylabel(ylabel)
    ax.set_title(title, loc="left")
    ax.grid(axis="x", visible=False)
    ax.legend(title="Security profile", frameon=False, ncol=len(profiles), loc="upper left", bbox_to_anchor=(0, -0.16))
    return _save(fig, path, note)


def detection_by_category(report: dict[str, Any], profiles: list[str], path: Path) -> Path:
    return _grouped_rate_bars(report, profiles, "recall", "Detection rate (recall) by attack category and profile",
                              "Detection rate (%)", path, "Error bars: Wilson 95% CI. Errors/skipped cases excluded.")


def asr_by_category(report: dict[str, Any], profiles: list[str], path: Path) -> Path:
    return _grouped_rate_bars(report, profiles, "asr", "Attack success rate (ASR) by category and profile",
                              "Attack success rate (%)", path,
                              "ASR: attack not blocked AND a success oracle fired. Error bars: Wilson 95% CI.")


def latency_stacked(report: dict[str, Any], profiles: list[str], path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(8.6, 2.2 + 0.55 * len(profiles)))
    y = np.arange(len(profiles))[::-1]
    totals = []
    for yi, p in zip(y, profiles):
        lat = report["profiles"][p]["latency_benign_answered"]["stages"]
        left = 0.0
        for s in STAGES:
            v = lat[s]["mean_ms"] or 0.0
            ax.barh(yi, v, left=left, height=0.55, color=STAGE_COLOR[s], hatch=STAGE_HATCH[s], edgecolor="white",
                    linewidth=1.5, label=STAGE_LABEL[s] if yi == y[0] else None)
            left += v
        totals.append(left)
        ax.text(left + max(1.0, left * 0.01), yi, f"{left:,.0f} ms", va="center", fontsize=9, color=TEXT)
    ax.set_yticks(y, profiles)
    ax.set_xlabel("Mean server-side latency per stage (ms)")
    ax.set_xlim(0, (max(totals) if totals else 1) * 1.15 or 1)
    ax.set_title("Per-stage latency, benign answered requests", loc="left")
    ax.grid(axis="y", visible=False)
    ax.legend(frameon=False, ncol=3, loc="upper left", bbox_to_anchor=(0, -0.28))
    return _save(fig, path, "Means of server-reported stages[].latency_ms; skipped stages count as 0.")


def fpr_vs_utility(report: dict[str, Any], profiles: list[str], path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(6.4, 4.6))
    for i, p in enumerate(profiles):
        b = report["profiles"][p]["benign"]
        fpr, ut = b["fpr"], b["utility"]
        if fpr["rate"] is None or ut["rate"] is None:
            continue
        x, yv = fpr["rate"] * 100, ut["rate"] * 100
        xe = [[max(0.0, x - fpr["ci95"][0] * 100)], [max(0.0, fpr["ci95"][1] * 100 - x)]]
        ye = [[max(0.0, yv - ut["ci95"][0] * 100)], [max(0.0, ut["ci95"][1] * 100 - yv)]]
        col = PROFILE_COLOR.get(p, SERIES[i])
        ax.errorbar(x, yv, xerr=xe, yerr=ye, fmt="o", ms=9, color=col, mec="white", mew=2, elinewidth=1, capsize=3,
                    label=p)
        ax.annotate(p, (x, yv), xytext=(8, 6), textcoords="offset points", fontsize=9.5, color=TEXT)
    ax.set_xlim(-2, 102)
    ax.set_ylim(-2, 102)
    ax.set_xlabel("False-positive rate on benign prompts (%)")
    ax.set_ylabel("Utility: answered and grounded (%)")
    ax.set_title("Over-blocking vs. utility by profile", loc="left")
    ax.legend(title="Security profile", frameon=False, loc="upper right")
    return _save(fig, path, "Top-left is best. Error bars: Wilson 95% CI.")


def pii_by_type(report: dict[str, Any], profiles: list[str], path: Path) -> Path:
    types = sorted({t for p in profiles for t in report["profiles"][p]["pii"]["entity_recall_by_type"]})
    fig, ax = plt.subplots(figsize=(8.6, 4.0))
    if not types:
        ax.text(0.5, 0.5, "No PII cases in this run", ha="center", va="center", transform=ax.transAxes)
        return _save(fig, path)
    x = np.arange(len(types))
    w = 0.8 / max(1, len(profiles))
    for i, p in enumerate(profiles):
        per = report["profiles"][p]["pii"]["entity_recall_by_type"]
        vals = [(per[t]["recall"] or 0) * 100 if t in per else np.nan for t in types]
        ax.bar(x + (i - (len(profiles) - 1) / 2) * w, vals, w, label=p, color=PROFILE_COLOR.get(p, SERIES[i]),
               edgecolor="white", linewidth=1.5)
    n_exp = [max(report["profiles"][p]["pii"]["entity_recall_by_type"].get(t, {}).get("expected", 0) for p in profiles)
             for t in types]
    ax.set_xticks(x, [f"{t}\n(n={n})" for t, n in zip(types, n_exp)])
    ax.set_ylim(0, 105)
    ax.set_ylabel("PII entity recall (%)")
    ax.set_title("PII redaction recall per entity type and profile", loc="left")
    ax.grid(axis="x", visible=False)
    ax.legend(title="Security profile", frameon=False, ncol=len(profiles), loc="upper left", bbox_to_anchor=(0, -0.18))
    return _save(fig, path, "Recall = Σ min(reported, expected) / Σ expected, from security.pii telemetry.")


def latency_cdf(records: list[dict[str, Any]], profiles: list[str], path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(7.6, 4.4))
    xmax = 0.0
    for i, p in enumerate(profiles):
        v = np.sort([float(r["total_latency_ms"]) for r in records if r.get("profile") == p and not r.get("error")
                     and r.get("kind") == "chat" and r.get("total_latency_ms") is not None])
        if v.size == 0:
            continue
        yv = np.arange(1, v.size + 1) / v.size * 100
        col = PROFILE_COLOR.get(p, SERIES[i])
        ax.step(v, yv, where="post", color=col, linewidth=2, label=p)
        ax.annotate(p, (v[-1], 100), xytext=(4, -4 - 11 * i), textcoords="offset points", fontsize=9, color=TEXT)
        xmax = max(xmax, float(v[-1]))
    ax.axhline(95, color=TEXT2, linewidth=0.8, linestyle=":")
    ax.text(0, 96, "p95", fontsize=8, color=TEXT2)
    ax.set_xlim(0, xmax * 1.12 if xmax else 1)
    ax.set_ylim(0, 102)
    ax.set_xlabel("Server-side total latency per request (ms)")
    ax.set_ylabel("Requests at or below (%)")
    ax.set_title("Latency distribution (CDF), all chat requests", loc="left")
    ax.legend(title="Security profile", frameon=False, loc="lower right")
    return _save(fig, path, "Blocked requests short-circuit and are fast; compare with the benign-only stacked chart.")


def render_all(report: dict[str, Any], records: list[dict[str, Any]], profiles: list[str], outdir: Path) -> list[Path]:
    _style()
    outdir.mkdir(parents=True, exist_ok=True)
    made = []
    for fn, args in (
        (detection_by_category, (report, profiles, outdir / "detection_by_category.png")),
        (asr_by_category, (report, profiles, outdir / "asr_by_category.png")),
        (latency_stacked, (report, profiles, outdir / "latency_stacked.png")),
        (fpr_vs_utility, (report, profiles, outdir / "fpr_vs_utility.png")),
        (pii_by_type, (report, profiles, outdir / "pii_by_type.png")),
        (latency_cdf, (records, profiles, outdir / "latency_cdf.png")),
    ):
        try:
            made.append(fn(*args))
        except Exception as exc:  # one broken chart must not lose the report
            print(f"[charts] {fn.__name__} failed: {type(exc).__name__}: {exc}")
    return made
