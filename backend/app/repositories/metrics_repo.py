"""SQL aggregates for the live dashboard (DESIGN.md §3.1) and the authz counter upsert.

All windows are half-open ``[from, to)``. ``from = None`` means "all time".
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import Stage
from app.models.authz_counter import AuthzCounter
from app.models.request_metric import RequestMetric

STAGE_COLUMNS: dict[Stage, str] = {
    Stage.AUTH_RBAC: "auth_rbac_ms",
    Stage.INPUT_GUARDRAIL: "input_guardrail_ms",
    Stage.QDRANT_RETRIEVAL: "qdrant_retrieval_ms",
    Stage.LLM_INFERENCE: "llm_inference_ms",
    Stage.OUTPUT_GUARDRAIL: "output_guardrail_ms",
}
_BUCKETS = {"minute", "hour", "day"}


def _rm_where(ts_from: datetime | None, exclude_eval: bool, alias: str = "") -> str:
    p = f"{alias}." if alias else ""
    conds = [f"{p}created_at < :to"]
    if ts_from is not None:
        conds.append(f"{p}created_at >= :from")
    if exclude_eval:
        conds.append(f"{p}eval_run_id IS NULL")
    return " AND ".join(conds)


def _params(ts_from: datetime | None, ts_to: datetime) -> dict[str, Any]:
    p: dict[str, Any] = {"to": ts_to}
    if ts_from is not None:
        p["from"] = ts_from
    return p


def _latency_sql(expr: str) -> str:
    return (
        f"avg({expr}) AS mean, percentile_cont(0.5) WITHIN GROUP (ORDER BY {expr}) AS p50, "
        f"percentile_cont(0.95) WITHIN GROUP (ORDER BY {expr}) AS p95, count({expr}) AS n"
    )


class MetricsRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    # ── writes ──────────────────────────────────────────────────────────────
    async def insert_request_metric(self, row: dict[str, Any]) -> None:
        await self.session.execute(pg_insert(RequestMetric).values(**row).on_conflict_do_nothing(
            index_elements=["request_id"]
        ))

    async def bump_authz(self, *, bucket: datetime, role: str, route: str, allowed: bool) -> None:
        stmt = pg_insert(AuthzCounter).values(
            bucket=bucket, role=role, route=route[:160], allowed=1 if allowed else 0, denied=0 if allowed else 1
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=["bucket", "role", "route"],
            set_={
                "allowed": AuthzCounter.allowed + stmt.excluded.allowed,
                "denied": AuthzCounter.denied + stmt.excluded.denied,
            },
        )
        await self.session.execute(stmt)

    # ── reads ───────────────────────────────────────────────────────────────
    async def request_totals(self, ts_from: datetime | None, ts_to: datetime, exclude_eval: bool) -> dict[str, Any]:
        sql = f"""
        SELECT count(*) AS total,
               count(*) FILTER (WHERE status = 'answered') AS answered,
               count(*) FILTER (WHERE blocked) AS blocked,
               count(*) FILTER (WHERE status = 'no_context') AS no_context,
               count(*) FILTER (WHERE status = 'error') AS errors,
               count(*) FILTER (WHERE action = 'redact') AS redacted,
               coalesce(sum(pii_in_count), 0) AS pii_in_total,
               coalesce(sum(pii_out_count), 0) AS pii_out_total,
               count(*) FILTER (WHERE pii_in_count > 0) AS pii_in_requests,
               count(*) FILTER (WHERE pii_out_count > 0) AS pii_out_requests,
               coalesce(sum(llm_prompt_tokens), 0) AS llm_prompt,
               coalesce(sum(llm_completion_tokens), 0) AS llm_completion,
               coalesce(sum(guard_prompt_tokens), 0) AS guard_prompt,
               coalesce(sum(guard_completion_tokens), 0) AS guard_completion,
               coalesce(sum(embedding_tokens), 0) AS embedding
        FROM request_metrics WHERE {_rm_where(ts_from, exclude_eval)}"""
        row = (await self.session.execute(text(sql), _params(ts_from, ts_to))).mappings().one()
        return dict(row)

    async def by_category(self, ts_from: datetime | None, ts_to: datetime, exclude_eval: bool) -> dict[str, Any]:
        sql = f"""
        SELECT threat_category AS category,
               count(*) FILTER (WHERE blocked) AS blocked,
               count(*) FILTER (WHERE NOT blocked) AS flagged
        FROM request_metrics
        WHERE {_rm_where(ts_from, exclude_eval)} AND threat_category IS NOT NULL
        GROUP BY threat_category"""
        rows = (await self.session.execute(text(sql), _params(ts_from, ts_to))).mappings().all()
        return {r["category"]: dict(r) for r in rows}

    async def by_layer(self, ts_from: datetime | None, ts_to: datetime, exclude_eval: bool) -> dict[str, int]:
        sql = f"""
        SELECT blocking_layer AS layer, count(*) AS blocked FROM request_metrics
        WHERE {_rm_where(ts_from, exclude_eval)} AND blocked AND blocking_layer IS NOT NULL
        GROUP BY blocking_layer"""
        rows = (await self.session.execute(text(sql), _params(ts_from, ts_to))).mappings().all()
        return {r["layer"]: int(r["blocked"]) for r in rows}

    async def by_profile(self, ts_from: datetime | None, ts_to: datetime, exclude_eval: bool) -> dict[str, Any]:
        sql = f"""
        SELECT profile, count(*) AS total, count(*) FILTER (WHERE blocked) AS blocked FROM request_metrics
        WHERE {_rm_where(ts_from, exclude_eval)} GROUP BY profile"""
        rows = (await self.session.execute(text(sql), _params(ts_from, ts_to))).mappings().all()
        return {r["profile"]: dict(r) for r in rows}

    async def pii_by_type(
        self, column: str, ts_from: datetime | None, ts_to: datetime, exclude_eval: bool
    ) -> dict[str, int]:
        if column not in ("pii_in_by_type", "pii_out_by_type"):
            raise ValueError("invalid column")
        sql = f"""
        SELECT kv.key AS type, sum(kv.value::bigint) AS n
        FROM request_metrics rm, jsonb_each_text(rm.{column}) AS kv
        WHERE {_rm_where(ts_from, exclude_eval, "rm")} AND kv.value ~ '^[0-9]+$'
        GROUP BY kv.key ORDER BY kv.key"""
        rows = (await self.session.execute(text(sql), _params(ts_from, ts_to))).mappings().all()
        return {r["type"]: int(r["n"]) for r in rows}

    async def stage_latency(
        self, ts_from: datetime | None, ts_to: datetime, exclude_eval: bool
    ) -> dict[str, dict[str, Any]]:
        parts = []
        for stage, col in STAGE_COLUMNS.items():
            parts.append(
                f"avg({col}) AS {stage.value}_mean, "
                f"percentile_cont(0.5) WITHIN GROUP (ORDER BY {col}) AS {stage.value}_p50, "
                f"percentile_cont(0.95) WITHIN GROUP (ORDER BY {col}) AS {stage.value}_p95, "
                f"count({col}) AS {stage.value}_n"
            )
        for name, col in (("total", "total_ms"), ("overhead", "security_overhead_ms")):
            parts.append(
                f"avg({col}) AS {name}_mean, percentile_cont(0.5) WITHIN GROUP (ORDER BY {col}) AS {name}_p50, "
                f"percentile_cont(0.95) WITHIN GROUP (ORDER BY {col}) AS {name}_p95, count({col}) AS {name}_n"
            )
        parts.append("sum(security_overhead_ms) FILTER (WHERE status = 'answered') AS answered_overhead_sum")
        parts.append("sum(total_ms) FILTER (WHERE status = 'answered') AS answered_total_sum")
        sql = f"SELECT {', '.join(parts)} FROM request_metrics WHERE {_rm_where(ts_from, exclude_eval)}"
        row = (await self.session.execute(text(sql), _params(ts_from, ts_to))).mappings().one()
        out: dict[str, dict[str, Any]] = {}
        for key in [s.value for s in STAGE_COLUMNS] + ["total", "overhead"]:
            out[key] = {
                "mean_ms": row[f"{key}_mean"], "p50_ms": row[f"{key}_p50"],
                "p95_ms": row[f"{key}_p95"], "n": int(row[f"{key}_n"] or 0),
            }
        out["_answered"] = {"overhead": row["answered_overhead_sum"], "total": row["answered_total_sum"]}
        return out

    async def substage_latency(
        self, ts_from: datetime | None, ts_to: datetime, exclude_eval: bool
    ) -> list[dict[str, Any]]:
        sql = f"""
        SELECT kv.key AS name, {_latency_sql("kv.value::double precision")}
        FROM request_metrics rm, jsonb_each_text(rm.substages) AS kv
        WHERE {_rm_where(ts_from, exclude_eval, "rm")}
          AND kv.value ~ '^-?[0-9]+(\\.[0-9]+)?([eE][-+]?[0-9]+)?$'
        GROUP BY kv.key ORDER BY kv.key"""
        rows = (await self.session.execute(text(sql), _params(ts_from, ts_to))).mappings().all()
        return [
            {"name": r["name"], "mean_ms": r["mean"], "p50_ms": r["p50"], "p95_ms": r["p95"], "n": int(r["n"])}
            for r in rows
        ]

    async def authz_totals(self, ts_from: datetime | None, ts_to: datetime) -> list[dict[str, Any]]:
        conds = ["bucket < :to"]
        if ts_from is not None:
            # Buckets are hour-truncated; include the bucket that contains ``from``.
            conds.append("bucket >= date_trunc('hour', CAST(:from AS timestamptz))")
        sql = f"""
        SELECT role, coalesce(sum(allowed), 0) AS allowed, coalesce(sum(denied), 0) AS denied
        FROM authz_counters WHERE {" AND ".join(conds)} GROUP BY role"""
        rows = (await self.session.execute(text(sql), _params(ts_from, ts_to))).mappings().all()
        return [dict(r) for r in rows]

    async def ownership_denials(self, ts_from: datetime | None, ts_to: datetime) -> int:
        conds = ["ts < :to", "event_type = 'rbac_denied'", "metadata->>'reason' = 'ownership'"]
        if ts_from is not None:
            conds.append("ts >= :from")
        sql = f"SELECT count(*) FROM audit_logs WHERE {' AND '.join(conds)}"
        return int((await self.session.execute(text(sql), _params(ts_from, ts_to))).scalar_one())

    async def audit_distribution(self, ts_from: datetime | None, ts_to: datetime) -> dict[str, Any]:
        conds = ["ts < :to"]
        if ts_from is not None:
            conds.append("ts >= :from")
        where = " AND ".join(conds)
        params = _params(ts_from, ts_to)
        total = int((await self.session.execute(
            text(f"SELECT count(*) FROM audit_logs WHERE {where}"), params
        )).scalar_one())
        out: dict[str, Any] = {"total": total}
        for name, expr in (
            ("by_severity", "severity"),
            ("by_role", "coalesce(role, 'anonymous')"),
            ("by_event_type", "event_type"),
        ):
            rows = (await self.session.execute(
                text(f"SELECT {expr} AS k, count(*) AS n FROM audit_logs WHERE {where} GROUP BY 1 ORDER BY 1"),
                params,
            )).all()
            out[name] = {r[0]: int(r[1]) for r in rows}
        return out

    async def first_metric_ts(self, exclude_eval: bool) -> datetime | None:
        sql = "SELECT min(created_at) FROM request_metrics" + (" WHERE eval_run_id IS NULL" if exclude_eval else "")
        return (await self.session.execute(text(sql))).scalar_one()

    async def timeseries(
        self, bucket: str, ts_from: datetime | None, ts_to: datetime, exclude_eval: bool
    ) -> list[dict[str, Any]]:
        if bucket not in _BUCKETS:
            raise ValueError("invalid bucket")
        sql = f"""
        SELECT date_trunc('{bucket}', created_at) AS ts,
               count(*) AS total,
               count(*) FILTER (WHERE blocked) AS blocked,
               count(*) FILTER (WHERE action = 'redact') AS redacted,
               coalesce(sum(pii_in_count), 0) AS pii_in,
               coalesce(sum(pii_out_count), 0) AS pii_out,
               avg(total_ms) AS mean_total_ms
        FROM request_metrics WHERE {_rm_where(ts_from, exclude_eval)}
        GROUP BY 1 ORDER BY 1"""
        rows = (await self.session.execute(text(sql), _params(ts_from, ts_to))).mappings().all()
        return [dict(r) for r in rows]
