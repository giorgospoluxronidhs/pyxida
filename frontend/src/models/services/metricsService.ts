import { request } from "../apiClient";
import type { MetricsSummary, SecurityConfig, Timeseries, WindowLabel } from "../types";

export const metricsService = {
  summary(window: WindowLabel, excludeEval: boolean, signal?: AbortSignal): Promise<MetricsSummary> {
    return request<MetricsSummary>("/admin/metrics/summary", { query: { window, exclude_eval: excludeEval }, signal });
  },
  timeseries(window: WindowLabel, excludeEval: boolean, signal?: AbortSignal): Promise<Timeseries> {
    return request<Timeseries>("/admin/metrics/timeseries", { query: { window, exclude_eval: excludeEval }, signal });
  },
  config(signal?: AbortSignal): Promise<SecurityConfig> {
    return request<SecurityConfig>("/admin/config", { signal });
  },
};
