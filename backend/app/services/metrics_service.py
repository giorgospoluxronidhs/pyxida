"""Metrics: recording (request_metrics, authz_counters) and the admin dashboard read side."""
from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.enums import Role, SecurityProfile, Severity, Stage, ThreatCategory
from app.repositories.metrics_repo import MetricsRepository
from app.schemas.chat import TokenUsage
from app.schemas.metrics import (
    AuditConfig,
    AuditSummary,
    CategoryStat,
    EncryptionConfig,
    GuardsConfig,
    LatencyStat,
    LatencySummary,
    LayerStat,
    LimitsConfig,
    MetricsSummary,
    ModelsConfig,
    OverheadLatency,
    PiiSummary,
    ProfileStat,
    RagConfig,
    RbacSummary,
    RequestsSummary,
    SecurityConfigOut,
    StageLatency,
    SubstageLatency,
    Timeseries,
    TimeseriesPoint,
    WindowOut,
)

logger = logging.getLogger("app.metrics")

WINDOWS: dict[str, timedelta | None] = {
    "1h": timedelta(hours=1), "24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30),
    "all": None,
}
_BUCKET_STEP = {"minute": timedelta(minutes=1), "hour": timedelta(hours=1), "day": timedelta(days=1)}
MAX_TIMESERIES_POINTS = 2000


def _ratio(num: float | int | None, den: float | int | None) -> float:
    if not den:
        return 0.0
    return round(float(num or 0) / float(den), 6)


def _f(v: Any) -> float | None:
    return None if v is None else round(float(v), 3)


def _truncate(ts: datetime, bucket: str) -> datetime:
    ts = ts.astimezone(UTC)
    if bucket == "minute":
        return ts.replace(second=0, microsecond=0)
    if bucket == "hour":
        return ts.replace(minute=0, second=0, microsecond=0)
    return ts.replace(hour=0, minute=0, second=0, microsecond=0)


class MetricsRecorder:
    """Writes metrics in their own short transactions (survive request rollback)."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = session_factory

    async def record_request(self, row: dict[str, Any]) -> None:
        try:
            async with self._factory() as session, session.begin():
                await MetricsRepository(session).insert_request_metric(row)
        except Exception:
            logger.exception("request_metrics insert failed")

    async def record_authz(self, *, role: str, route: str, allowed: bool) -> None:
        bucket = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
        try:
            async with self._factory() as session, session.begin():
                await MetricsRepository(session).bump_authz(bucket=bucket, role=role, route=route, allowed=allowed)
        except Exception:
            logger.exception("authz counter update failed")


class MetricsService:
    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self.repo = MetricsRepository(session)
        self.settings = settings

    @staticmethod
    def window_bounds(label: str, now: datetime | None = None) -> tuple[datetime | None, datetime]:
        now = now or datetime.now(UTC)
        delta = WINDOWS[label]
        return (now - delta if delta is not None else None), now

    async def summary(self, label: str, exclude_eval: bool) -> MetricsSummary:
        ts_from, ts_to = self.window_bounds(label)
        r = self.repo
        tot = await r.request_totals(ts_from, ts_to, exclude_eval)
        n = int(tot["total"])
        b = int(tot["blocked"])
        cats = await r.by_category(ts_from, ts_to, exclude_eval)
        layers = await r.by_layer(ts_from, ts_to, exclude_eval)
        profiles = await r.by_profile(ts_from, ts_to, exclude_eval)
        pii_in = await r.pii_by_type("pii_in_by_type", ts_from, ts_to, exclude_eval)
        pii_out = await r.pii_by_type("pii_out_by_type", ts_from, ts_to, exclude_eval)
        lat = await r.stage_latency(ts_from, ts_to, exclude_eval)
        subs = await r.substage_latency(ts_from, ts_to, exclude_eval)
        authz = await r.authz_totals(ts_from, ts_to)
        ownership = await r.ownership_denials(ts_from, ts_to)
        audit = await r.audit_distribution(ts_from, ts_to)

        by_category = []
        for c in ThreatCategory:
            row = cats.get(c.value, {})
            blocked = int(row.get("blocked", 0))
            by_category.append(CategoryStat(
                category=c, blocked=blocked, flagged=int(row.get("flagged", 0)),
                block_rate=_ratio(blocked, n), share_of_blocked=_ratio(blocked, b),
            ))
        allowed_total = sum(int(a["allowed"]) for a in authz)
        denied_total = sum(int(a["denied"]) for a in authz)
        denied_by_role = {Role(a["role"]): int(a["denied"]) for a in authz if a["role"] in Role._value2member_map_}
        answered = lat["_answered"]
        overhead = lat["overhead"]
        return MetricsSummary(
            window=WindowOut(label=label, from_=ts_from, to=ts_to),  # type: ignore[arg-type]
            exclude_eval=exclude_eval,
            requests=RequestsSummary(
                total=n, answered=int(tot["answered"]), blocked=b, no_context=int(tot["no_context"]),
                errors=int(tot["errors"]), redacted=int(tot["redacted"]),
                block_rate=_ratio(b, n), redaction_rate=_ratio(tot["redacted"], n),
            ),
            by_category=by_category,
            by_layer=[LayerStat(layer=s, blocked=layers.get(s.value, 0)) for s in Stage],
            by_profile=[
                ProfileStat(profile=p, total=int(profiles.get(p.value, {}).get("total", 0)),
                            blocked=int(profiles.get(p.value, {}).get("blocked", 0)))
                for p in SecurityProfile
            ],
            pii=PiiSummary(
                input_total=int(tot["pii_in_total"]), output_total=int(tot["pii_out_total"]),
                input_requests=int(tot["pii_in_requests"]), output_requests=int(tot["pii_out_requests"]),
                input_request_rate=_ratio(tot["pii_in_requests"], n),
                output_request_rate=_ratio(tot["pii_out_requests"], n),
                input_by_type=pii_in, output_by_type=pii_out,
            ),
            latency=LatencySummary(
                stages=[
                    StageLatency(stage=s, mean_ms=_f(lat[s.value]["mean_ms"]), p50_ms=_f(lat[s.value]["p50_ms"]),
                                 p95_ms=_f(lat[s.value]["p95_ms"]), n=lat[s.value]["n"])
                    for s in Stage
                ],
                total=LatencyStat(mean_ms=_f(lat["total"]["mean_ms"]), p50_ms=_f(lat["total"]["p50_ms"]),
                                  p95_ms=_f(lat["total"]["p95_ms"]), n=lat["total"]["n"]),
                security_overhead=OverheadLatency(
                    mean_ms=_f(overhead["mean_ms"]), p50_ms=_f(overhead["p50_ms"]), p95_ms=_f(overhead["p95_ms"]),
                    n=overhead["n"],
                    share_of_total=(
                        round(float(answered["overhead"] or 0) / float(answered["total"]), 6)
                        if answered["total"] else None
                    ),
                ),
                substages=[
                    SubstageLatency(name=s["name"], mean_ms=_f(s["mean_ms"]), p50_ms=_f(s["p50_ms"]),
                                    p95_ms=_f(s["p95_ms"]), n=s["n"])
                    for s in subs
                ],
            ),
            rbac=RbacSummary(
                allowed=allowed_total, denied=denied_total,
                denial_rate=_ratio(denied_total, allowed_total + denied_total),
                ownership_denials=ownership, denied_by_role=denied_by_role,
            ),
            audit=AuditSummary(
                total=audit["total"],
                by_severity={s.value: int(audit["by_severity"].get(s.value, 0)) for s in Severity},
                by_role=audit["by_role"],
                by_event_type=audit["by_event_type"],
            ),
            tokens=TokenUsage(
                llm_prompt=int(tot["llm_prompt"]), llm_completion=int(tot["llm_completion"]),
                guard_prompt=int(tot["guard_prompt"]), guard_completion=int(tot["guard_completion"]),
                embedding=int(tot["embedding"]),
            ),
            generated_at=datetime.now(UTC),
        )

    @staticmethod
    def bucket_for(label: str) -> str:
        return {"1h": "minute", "24h": "hour"}.get(label, "day")

    async def timeseries(self, label: str, exclude_eval: bool) -> Timeseries:
        ts_from, ts_to = self.window_bounds(label)
        bucket = self.bucket_for(label)
        rows = await self.repo.timeseries(bucket, ts_from, ts_to, exclude_eval)
        by_ts = {_truncate(r["ts"], bucket): r for r in rows}
        start = ts_from
        if start is None:
            first = await self.repo.first_metric_ts(exclude_eval)
            start = first
        points: list[TimeseriesPoint] = []
        if start is not None:
            step = _BUCKET_STEP[bucket]
            cur = _truncate(start, bucket)
            end = _truncate(ts_to, bucket)
            while cur <= end and len(points) < MAX_TIMESERIES_POINTS:
                r = by_ts.get(cur)
                points.append(TimeseriesPoint(
                    ts=cur,
                    total=int(r["total"]) if r else 0,
                    blocked=int(r["blocked"]) if r else 0,
                    redacted=int(r["redacted"]) if r else 0,
                    pii_in=int(r["pii_in"]) if r else 0,
                    pii_out=int(r["pii_out"]) if r else 0,
                    mean_total_ms=_f(r["mean_total_ms"]) if r else None,
                ))
                cur += step
        return Timeseries(bucket=bucket, points=points)  # type: ignore[arg-type]

    def security_config(self) -> SecurityConfigOut:
        s = self.settings
        return SecurityConfigOut(
            environment=s.environment,
            default_profile=s.default_security_profile,
            eval_mode_enabled=s.eval_mode_enabled,
            demo_mode=s.demo_mode,
            telemetry_detail=s.telemetry_detail,
            guards=GuardsConfig(
                moderation=s.guard_moderation_enabled, llm_classifier=s.guard_llm_classifier_enabled,
                tone_judge=s.guard_tone_judge_enabled, grounding_mode=s.guard_grounding_mode,
                link_policy=s.guard_link_policy_enabled, fail_closed=s.guard_fail_closed,
                datamarking=s.prompt_datamarking, ner=s.pii_ner_enabled,
            ),
            limits=LimitsConfig(
                max_input_chars=s.max_input_chars, chat_per_minute=s.rate_limit_chat_per_minute,
                chat_per_day=s.rate_limit_chat_per_day, max_upload_mb=s.max_upload_mb,
            ),
            rag=RagConfig(top_k=s.rag_top_k, min_score=s.rag_min_score),
            models=ModelsConfig(
                chat=s.openai_chat_model, guard=s.openai_guard_model, embedding=s.openai_embedding_model,
                moderation=s.openai_moderation_model,
            ),
            encryption=EncryptionConfig(
                active_key_id=s.message_encryption_active_key_id, key_count=len(s.encryption_keys)
            ),
            audit=AuditConfig(),
        )
