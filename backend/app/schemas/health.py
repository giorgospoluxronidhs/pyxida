from __future__ import annotations

from typing import Literal

from app.schemas.common import APIModel


class LiveOut(APIModel):
    status: Literal["ok"] = "ok"


class KnowledgeBaseOut(APIModel):
    documents: int


class ReadyOut(APIModel):
    status: Literal["ok", "degraded"]
    checks: dict[str, Literal["ok", "fail"]]
    knowledge_base: KnowledgeBaseOut
    version: str
