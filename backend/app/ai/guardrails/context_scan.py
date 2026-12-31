"""Chunk injection scanner used at ingestion (quarantine) and at retrieval (drop) time.

Uses every rule whose scope includes ``context``: the indirect-injection family plus the overt
injection/jailbreak/obfuscation rules that also make sense inside a document. The chunk score
is the noisy-OR over all matched rules (single category: indirect_injection).
"""
from __future__ import annotations

from dataclasses import dataclass

from app.ai.guardrails.heuristics import HeuristicDetector


@dataclass(slots=True, frozen=True)
class ContextScanResult:
    score: float
    matched_rules: tuple[str, ...]

    def flagged(self, threshold: float) -> bool:
        return self.score >= threshold


class ContextScanner:
    def __init__(self, detector: HeuristicDetector | None = None) -> None:
        self._detector = detector or HeuristicDetector()

    def scan(self, text: str) -> ContextScanResult:
        res = self._detector.analyze(text, scope="context")
        return ContextScanResult(score=res.combined_score, matched_rules=res.matched_rules)
