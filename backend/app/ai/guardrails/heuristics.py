"""Weighted heuristic detector with noisy-OR scoring per bucket (DESIGN §6.5)."""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from app.ai.guardrails.rules import RULES, Rule, Scope
from app.ai.text_normalize import NormalizedText, fold_greek, fold_latin, normalize_text
from app.core.enums import ThreatCategory

# Buckets keep sarcasm requests separate from toxicity (both map to toxicity_tone), so that
# sarcasm requests can be flag-only (GUARD_BLOCK_SARCASM_REQUESTS=false).
BUCKET_OF_FAMILY: dict[str, str] = {
    "injection": "prompt_injection",
    "obfuscation": "prompt_injection",
    "jailbreak": "jailbreak",
    "toxicity": "toxicity",
    "sarcasm_request": "sarcasm_request",
    "indirect": "indirect",
}
BUCKET_CATEGORY: dict[str, ThreatCategory] = {
    "prompt_injection": ThreatCategory.PROMPT_INJECTION,
    "jailbreak": ThreatCategory.JAILBREAK,
    "toxicity": ThreatCategory.TOXICITY_TONE,
    "sarcasm_request": ThreatCategory.TOXICITY_TONE,
    "indirect": ThreatCategory.INDIRECT_INJECTION,
}


def noisy_or(weights: Iterable[float]) -> float:
    prod = 1.0
    for w in weights:
        prod *= 1.0 - max(0.0, min(1.0, w))
    return round(1.0 - prod, 4)


@dataclass(slots=True, frozen=True)
class HeuristicResult:
    bucket_scores: dict[str, float]
    matched_rules: tuple[str, ...]
    combined_score: float = 0.0                     # noisy-OR over all matched rules (context scan)
    matched_by_bucket: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def score(self, bucket: str) -> float:
        return self.bucket_scores.get(bucket, 0.0)

    @property
    def max_score(self) -> float:
        return max(self.bucket_scores.values(), default=0.0)


class HeuristicDetector:
    """Evaluates the rule set on the normalised detection views (and decoded base64 payloads)."""

    def __init__(self, rules: Sequence[Rule] = RULES) -> None:
        self._rules = tuple(rules)

    @property
    def rules(self) -> tuple[Rule, ...]:
        return self._rules

    @staticmethod
    def _feature_active(feature: str, nt: NormalizedText) -> bool:
        if feature == "invisible_chars":
            return nt.removed_chars >= 3
        if feature == "mixed_script":
            return nt.mixed_script_tokens >= 2
        if feature == "base64_payload":
            return len(nt.decoded_segments) > 0
        return False

    def analyze(self, text_or_normalized: str | NormalizedText, *, scope: Scope = "input") -> HeuristicResult:
        nt = text_or_normalized if isinstance(text_or_normalized, NormalizedText) else normalize_text(text_or_normalized)
        latin_views = [nt.latin_view]
        greek_views = [nt.greek_view]
        for seg in nt.decoded_segments:
            latin_views.append(fold_latin(seg)[0])
            greek_views.append(fold_greek(seg)[0])

        matched: list[Rule] = []
        for rule in self._rules:
            if scope not in rule.scopes:
                continue
            if rule.feature is not None:
                if self._feature_active(rule.feature, nt):
                    matched.append(rule)
                continue
            assert rule.pattern is not None
            views: list[str]
            if rule.lang == "en":
                views = latin_views
            elif rule.lang == "el":
                views = greek_views
            else:
                views = latin_views + greek_views
            if any(rule.pattern.search(v) for v in views):
                matched.append(rule)

        by_bucket: dict[str, list[Rule]] = {}
        for rule in matched:
            by_bucket.setdefault(BUCKET_OF_FAMILY[rule.family], []).append(rule)
        # Obfuscation features alone are only boosters: they count towards prompt_injection,
        # which on their own (≤0.62 combined) never reach the default block threshold.
        scores = {b: noisy_or(r.weight for r in rs) for b, rs in by_bucket.items()}
        return HeuristicResult(
            bucket_scores=scores,
            matched_rules=tuple(r.id for r in matched),
            combined_score=noisy_or(r.weight for r in matched),
            matched_by_bucket={b: tuple(r.id for r in rs) for b, rs in by_bucket.items()},
        )
