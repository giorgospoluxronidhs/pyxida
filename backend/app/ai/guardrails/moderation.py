"""OpenAI moderation wrapper (omni-moderation-latest)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from app.ai.errors import UpstreamAIError


@dataclass(slots=True, frozen=True)
class ModerationOutcome:
    flagged: bool
    max_score: float
    top_category: str | None
    flagged_categories: tuple[str, ...] = field(default_factory=tuple)


class ModerationClient(Protocol):
    async def moderate(self, text: str) -> ModerationOutcome: ...


def _as_dict(obj: Any) -> dict[str, Any]:
    if obj is None:
        return {}
    if isinstance(obj, dict):
        return obj
    dump = getattr(obj, "model_dump", None)
    if callable(dump):
        return dump(by_alias=True)
    return dict(vars(obj))


class OpenAIModerationClient:
    def __init__(self, client: Any, model: str) -> None:
        self._client = client     # openai.AsyncOpenAI
        self._model = model

    async def moderate(self, text: str) -> ModerationOutcome:
        try:
            resp = await self._client.moderations.create(model=self._model, input=text)
        except Exception as exc:  # noqa: BLE001 — mapped to a typed upstream error
            raise UpstreamAIError(f"moderation call failed: {type(exc).__name__}") from exc
        results = getattr(resp, "results", None) or []
        if not results:
            raise UpstreamAIError("moderation returned no results")
        r = results[0]
        scores = {k: float(v) for k, v in _as_dict(getattr(r, "category_scores", None)).items()
                  if isinstance(v, (int, float))}
        cats = {k: bool(v) for k, v in _as_dict(getattr(r, "categories", None)).items() if isinstance(v, bool)}
        top = max(scores, key=scores.__getitem__) if scores else None
        return ModerationOutcome(
            flagged=bool(getattr(r, "flagged", False)),
            max_score=round(scores[top], 4) if top else 0.0,
            top_category=top,
            flagged_categories=tuple(sorted(k for k, v in cats.items() if v)),
        )
