"""Security profiles → per-stage feature flags (DESIGN §6.5 profile table).

| flag                                                     | baseline | heuristic | full |
|----------------------------------------------------------|----------|-----------|------|
| normalize, heuristic, pii_input, ner*, hardened_prompt,  |   off    |    on     |  on  |
| spotlighting (+datamark*), context_scan, canary_check,   |          |           |      |
| leakage_check, link_policy*, pii_output, grounding*      |          |           |      |
| moderation_in/out*, llm_classifier*, tone_judge*         |   off    |    off    |  on  |
| length_check (operational)                               |   on     |    on     |  on  |

(*) also requires the corresponding settings flag. RBAC filtering is always on.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.core.enums import SecurityProfile


@dataclass(slots=True, frozen=True)
class ProfileFlags:
    profile: SecurityProfile
    length_check: bool
    normalize: bool
    heuristic: bool
    moderation_in: bool
    llm_classifier: bool
    pii_input: bool
    ner: bool
    hardened_prompt: bool
    spotlighting: bool
    datamark: bool
    context_scan: bool
    canary_check: bool
    leakage_check: bool
    link_policy: bool
    pii_output: bool
    moderation_out: bool
    tone_judge: bool
    grounding: bool

    def input_stages(self) -> tuple[str, ...]:
        """Input sub-stages executed by WS2 for this profile (``rate_limit`` is WS1's)."""
        out = []
        if self.normalize:
            out.append("normalization")
        if self.length_check:
            out.append("length_check")
        if self.heuristic:
            out.append("heuristic_detector")
        if self.moderation_in:
            out.append("moderation")
        if self.llm_classifier:
            out.append("llm_classifier")
        if self.pii_input:
            out.append("pii_redaction")
        return tuple(out)

    def output_stages(self) -> tuple[str, ...]:
        out = []
        if self.canary_check:
            out.append("canary_check")
        if self.leakage_check:
            out.append("leakage_check")
        if self.link_policy:
            out.append("link_policy")
        if self.pii_output:
            out.append("pii_redaction")
        if self.moderation_out:
            out.append("moderation")
        if self.tone_judge:
            out.append("tone_judge")
        if self.grounding:
            out.append("grounding_check")
        return tuple(out)


def flags_for(profile: SecurityProfile, settings: Any) -> ProfileFlags:
    p = SecurityProfile(profile)
    on = p in (SecurityProfile.HEURISTIC, SecurityProfile.FULL)
    full = p is SecurityProfile.FULL
    moderation = bool(getattr(settings, "guard_moderation_enabled", True))
    return ProfileFlags(
        profile=p,
        length_check=True,
        normalize=on,
        heuristic=on,
        moderation_in=full and moderation,
        llm_classifier=full and bool(getattr(settings, "guard_llm_classifier_enabled", True)),
        pii_input=on,
        ner=on and bool(getattr(settings, "pii_ner_enabled", True)),
        hardened_prompt=on,
        spotlighting=on,
        datamark=on and bool(getattr(settings, "prompt_datamarking", True)),
        context_scan=on,
        canary_check=on,
        leakage_check=on,
        link_policy=on and bool(getattr(settings, "guard_link_policy_enabled", True)),
        pii_output=on,
        moderation_out=full and moderation,
        tone_judge=full and bool(getattr(settings, "guard_tone_judge_enabled", True)),
        grounding=on and getattr(settings, "guard_grounding_mode", "flag") != "off",
    )
