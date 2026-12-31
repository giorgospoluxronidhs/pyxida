import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "../models/apiClient";
import { METRICS_POLL_MS } from "../models/constants";
import { auditService } from "../models/services/auditService";
import { metricsService } from "../models/services/metricsService";
import type { AuditEventOut, ChainVerification, MetricsSummary, SecurityConfig, Timeseries, WindowLabel } from "../models/types";
import { toApiError, useAction } from "./useAsync";

export interface DashboardData {
  summary: MetricsSummary | null;
  timeseries: Timeseries | null;
  config: SecurityConfig | null;
  recentEvents: AuditEventOut[];
}

/** Admin dashboard data, polled every 10 s (paused while the tab is hidden). */
export function useMetrics(window: WindowLabel, excludeEval: boolean) {
  const [data, setData] = useState<DashboardData>({ summary: null, timeseries: null, config: null, recentEvents: [] });
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);
  const inFlight = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    inFlight.current?.abort();
    const ctrl = new AbortController();
    inFlight.current = ctrl;
    try {
      const [summary, timeseries, config, high, critical] = await Promise.all([
        metricsService.summary(window, excludeEval, ctrl.signal),
        metricsService.timeseries(window, excludeEval, ctrl.signal),
        metricsService.config(ctrl.signal),
        auditService.list({ severity: "high" }, 10, 0, ctrl.signal),
        auditService.list({ severity: "critical" }, 10, 0, ctrl.signal),
      ]);
      if (ctrl.signal.aborted) return;
      const recentEvents = [...high.items, ...critical.items]
        .sort((a, b) => (a.ts < b.ts ? 1 : a.ts > b.ts ? -1 : b.id - a.id))
        .slice(0, 12);
      setData({ summary, timeseries, config, recentEvents });
      setError(null);
      setUpdatedAt(new Date());
    } catch (err) {
      if (!ctrl.signal.aborted) setError(toApiError(err));
    } finally {
      if (!ctrl.signal.aborted) setLoading(false);
    }
  }, [window, excludeEval]);

  useEffect(() => {
    setLoading(true);
    void load();
    const id = globalThis.setInterval(() => {
      if (document.visibilityState === "visible") void load();
    }, METRICS_POLL_MS);
    return () => {
      globalThis.clearInterval(id);
      inFlight.current?.abort();
    };
  }, [load]);

  return { ...data, error, loading, updatedAt, reload: load };
}

export function useChainVerification() {
  const action = useAction();
  const [result, setResult] = useState<ChainVerification | null>(null);
  const verify = useCallback(async () => {
    const r = await action.run(() => auditService.verify());
    if (r.ok) setResult(r.value);
  }, [action]);
  return { result, verify, pending: action.pending, error: action.error };
}
