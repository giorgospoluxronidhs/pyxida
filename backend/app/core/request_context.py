"""Per-request context shared by middleware, dependencies and services."""
from __future__ import annotations

import contextvars
from dataclasses import dataclass, field
from time import perf_counter
from typing import TYPE_CHECKING, Any

from fastapi import Request

if TYPE_CHECKING:
    from app.ai.contracts import StageResult
    from app.security.eval_mode import EvalContext

request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("request_id", default=None)


@dataclass(slots=True)
class RequestContext:
    request_id: str
    t_start: float
    ip: str | None
    method: str
    endpoint: str                     # "POST /api/v1/chat" (route template, never the raw path)
    user_agent: str | None = None
    auth_results: list[StageResult] = field(default_factory=list)
    eval: EvalContext | None = None

    def elapsed_ms(self) -> float:
        return (perf_counter() - self.t_start) * 1000.0


def template_for(actual_path: str, route_path: str | None) -> str:
    """Full route template, e.g. ``/api/v1/conversations/{conversation_id}``.

    Since FastAPI 0.16x, ``scope["route"].path`` only carries the template relative to
    the innermost router, so outer (static) prefixes are recovered from the actual
    path. Path parameters therefore never leak raw values into audit/metrics keys.
    """
    if not route_path:
        return "<unmatched>"
    suffix = [s for s in route_path.split("/") if s]
    actual = [s for s in actual_path.split("/") if s]
    prefix = actual[: max(0, len(actual) - len(suffix))]
    return "/" + "/".join(prefix + suffix)


def route_template(request: Request) -> str:
    route: Any = request.scope.get("route")
    path = template_for(request.url.path, getattr(route, "path", None))
    return f"{request.method} {path}"[:160]


def client_ip(request: Request) -> str | None:
    # uvicorn --proxy-headers rewrites scope["client"] from X-Forwarded-For, but only
    # for peers in FORWARDED_ALLOW_IPS (the edge subnet); nginx overwrites XFF.
    if request.client is None:
        return None
    return request.client.host[:45]


def build_request_context(request: Request) -> RequestContext:
    state = request.state
    ctx = getattr(state, "ctx", None)
    if isinstance(ctx, RequestContext):
        ctx.endpoint = route_template(request)
        return ctx
    ua = request.headers.get("user-agent")
    ctx = RequestContext(
        request_id=getattr(state, "request_id", None) or "",
        t_start=getattr(state, "t_start", None) or perf_counter(),
        ip=client_ip(request),
        method=request.method,
        endpoint=route_template(request),
        user_agent=ua[:256] if ua else None,
    )
    if not hasattr(state, "auth_results"):
        state.auth_results = []
    ctx.auth_results = state.auth_results
    state.ctx = ctx
    return ctx


async def get_request_context(request: Request) -> RequestContext:
    """FastAPI dependency."""
    return build_request_context(request)
