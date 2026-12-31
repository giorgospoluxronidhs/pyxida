"""Pure-ASGI middleware: request id, timing, API security headers, last-resort 500.

* Generates a server-side uuid4 request id (client-supplied ids are ignored) and
  exposes it as ``X-Request-ID`` on every response.
* Stores ``request_id`` and ``t_start`` (perf_counter) in ``scope["state"]``.
* Adds ``Cache-Control: no-store``, ``X-Content-Type-Options: nosniff`` and a
  restrictive CSP/frame policy to API responses.
* Converts unhandled exceptions into the standard 500 envelope (no stack traces).
"""
from __future__ import annotations

import json
import logging
import uuid
from time import perf_counter
from typing import Any

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.errors import error_body
from app.core.request_context import request_id_var

logger = logging.getLogger("app.middleware")

_API_HEADERS: tuple[tuple[str, str], ...] = (
    ("Cache-Control", "no-store"),
    ("Pragma", "no-cache"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp, *, docs_prefix: str = "/api/docs") -> None:
        self.app = app
        self.docs_prefix = docs_prefix

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = str(uuid.uuid4())
        state: dict[str, Any] = scope.setdefault("state", {})
        state["request_id"] = request_id
        state["t_start"] = perf_counter()
        state["auth_results"] = []
        token = request_id_var.set(request_id)
        path: str = scope.get("path", "")
        is_docs = path.startswith(self.docs_prefix) or path == "/api/openapi.json"
        response_started = False

        async def send_wrapper(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                for name, value in _API_HEADERS:
                    if is_docs and name == "Content-Security-Policy":
                        continue  # Swagger UI needs its own assets (docs are off by default)
                    if name not in headers:
                        headers[name] = value
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception:
            logger.exception("unhandled exception", extra={"path_template": _template(scope)})
            if response_started:
                raise
            body = json.dumps(
                error_body("internal_error", "An internal error occurred.", request_id, None)
            ).encode()
            headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"x-request-id", request_id.encode()),
            ] + [(k.lower().encode(), v.encode()) for k, v in _API_HEADERS]
            await send({"type": "http.response.start", "status": 500, "headers": headers})
            await send({"type": "http.response.body", "body": body})
        finally:
            request_id_var.reset(token)


def _template(scope: Scope) -> str:
    from app.core.request_context import template_for

    return template_for(scope.get("path", ""), getattr(scope.get("route"), "path", None))
