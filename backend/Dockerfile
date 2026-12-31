# ── Builder: virtualenv with all pinned dependencies (incl. spaCy model wheels) ──
FROM python:3.12.16-slim-trixie AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-compile -r /tmp/requirements.txt

# Pre-bake tiktoken encodings: the runtime rootfs is read-only and has no cache dir.
ENV TIKTOKEN_CACHE_DIR=/opt/tiktoken
RUN mkdir -p /opt/tiktoken \
 && python -c "import tiktoken; tiktoken.get_encoding('cl100k_base'); tiktoken.get_encoding('o200k_base')" \
 && chmod -R a+rX /opt/tiktoken

# ── Runtime ───────────────────────────────────────────────────────────────────
FROM python:3.12.16-slim-trixie AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TIKTOKEN_CACHE_DIR=/opt/tiktoken \
    KB_DIR=/app/knowledge_base \
    HOME=/tmp

RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin app

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/tiktoken /opt/tiktoken

WORKDIR /app
# Code is owned by root and not writable by the runtime user.
COPY --chown=root:root alembic.ini /app/alembic.ini
COPY --chown=root:root alembic /app/alembic
COPY --chown=root:root app /app/app
COPY --chown=root:root docker-entrypoint.sh /app/docker-entrypoint.sh
RUN chmod -R a+rX,go-w /app && chmod 0755 /app/docker-entrypoint.sh && mkdir -p /app/knowledge_base

USER 10001:10001
EXPOSE 8000

ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
