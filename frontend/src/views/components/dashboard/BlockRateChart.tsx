import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { CATEGORY_LABELS, SERIES_COLORS } from "../../../models/constants";
import type { MetricsSummary } from "../../../models/types";
import { AXIS, ChartCard, EmptyChart, GRID, pct } from "./ChartCard";

/** Block rate per threat category = blocked_c / N (DESIGN 3.1). */
export function BlockRateChart({ summary }: { summary: MetricsSummary }) {
  const data = summary.by_category
    .filter((c) => c.blocked > 0 || c.flagged > 0)
    .map((c) => ({ name: CATEGORY_LABELS[c.category] ?? c.category, rate: c.block_rate, blocked: c.blocked, flagged: c.flagged, share: c.share_of_blocked }))
    .sort((a, b) => b.rate - a.rate);
  return (
    <ChartCard title="Block rate by threat category" subtitle="Blocked requests of category c divided by all chat requests"
      table={{ columns: ["Category", "Block rate", "Blocked", "Flagged (not blocked)", "Share of blocked"],
        rows: data.map((d) => [d.name, pct(d.rate), d.blocked, d.flagged, pct(d.share)]) }}>
      {data.length === 0 ? <EmptyChart /> : (
        <ResponsiveContainer width="100%" height={Math.max(160, data.length * 34 + 40)}>
          <BarChart data={data} layout="vertical" margin={{ left: 8, right: 24, top: 4, bottom: 4 }}>
            <CartesianGrid {...GRID} horizontal={false} vertical />
            <XAxis type="number" tickFormatter={(v: number) => pct(v, 0)} {...AXIS} />
            <YAxis type="category" dataKey="name" width={140} {...AXIS} />
            <Tooltip formatter={(v) => pct(Number(v))} cursor={{ fill: "rgba(11,11,11,0.04)" }} />
            <Bar dataKey="rate" name="Block rate" fill={SERIES_COLORS[0]} radius={[0, 4, 4, 0]} barSize={18} />
          </BarChart>
        </ResponsiveContainer>
      )}
    </ChartCard>
  );
}
