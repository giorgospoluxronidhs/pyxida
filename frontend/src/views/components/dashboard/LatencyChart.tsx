import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { STAGE_LABELS, STAGE_ORDER, SERIES_COLORS } from "../../../models/constants";
import type { MetricsSummary } from "../../../models/types";
import { formatMs } from "../chat/StageLatencyBar";
import { AXIS, ChartCard, EmptyChart, GRID, pct } from "./ChartCard";

export function LatencyChart({ summary }: { summary: MetricsSummary }) {
  const l = summary.latency;
  const data = STAGE_ORDER.map((s) => {
    const st = l.stages.find((x) => x.stage === s);
    return { name: STAGE_LABELS[s], mean: st?.mean_ms ?? null, p95: st?.p95_ms ?? null, p50: st?.p50_ms ?? null, n: st?.n ?? 0 };
  });
  const has = data.some((d) => d.n > 0);
  const subs = [...l.substages].sort((a, b) => (b.mean_ms ?? 0) - (a.mean_ms ?? 0));
  return (
    <ChartCard title="Latency per pipeline stage" className="span-2"
      subtitle={`Total mean ${formatMs(l.total.mean_ms)} · p95 ${formatMs(l.total.p95_ms)} · security overhead mean ${formatMs(l.security_overhead.mean_ms)} (${pct(l.security_overhead.share_of_total)} of answered time)`}
      table={{ columns: ["Stage / sub-stage", "Mean", "p50", "p95", "n"],
        rows: [...data.map((d) => [d.name, formatMs(d.mean), formatMs(d.p50), formatMs(d.p95), d.n]),
          ...subs.map((s) => [s.name, formatMs(s.mean_ms), formatMs(s.p50_ms), formatMs(s.p95_ms), s.n])] }}>
      {!has ? <EmptyChart /> : (
        <ResponsiveContainer width="100%" height={240}>
          <BarChart data={data} margin={{ left: 8, right: 8, top: 8, bottom: 4 }} barGap={2}>
            <CartesianGrid {...GRID} />
            <XAxis dataKey="name" interval={0} {...AXIS} tick={{ ...AXIS.tick, fontSize: 11 }} />
            <YAxis width={56} tickFormatter={(v: number) => formatMs(v)} {...AXIS} />
            <Tooltip formatter={(v) => formatMs(v === null || v === undefined ? null : Number(v))} cursor={{ fill: "rgba(11,11,11,0.04)" }} />
            <Legend wrapperStyle={{ fontSize: 12 }} />
            <Bar dataKey="mean" name="Mean" fill={SERIES_COLORS[0]} radius={[4, 4, 0, 0]} barSize={18} />
            <Bar dataKey="p95" name="p95" fill={SERIES_COLORS[1]} radius={[4, 4, 0, 0]} barSize={18} />
          </BarChart>
        </ResponsiveContainer>
      )}
    </ChartCard>
  );
}
