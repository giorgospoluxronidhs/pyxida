import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { STAGE_LABELS, STAGE_ORDER, SERIES_COLORS } from "../../../models/constants";
import type { MetricsSummary } from "../../../models/types";
import { AXIS, ChartCard, EmptyChart, GRID } from "./ChartCard";

/** Which defence layer stopped the request, plus per-profile totals. */
export function CategoryChart({ summary }: { summary: MetricsSummary }) {
  const byLayer = STAGE_ORDER.map((s) => ({
    name: STAGE_LABELS[s],
    blocked: summary.by_layer.find((l) => l.layer === s)?.blocked ?? 0,
  }));
  const anyBlocked = byLayer.some((d) => d.blocked > 0);
  const profiles = summary.by_profile.map((p) => ({ name: p.profile, allowed: p.total - p.blocked, blocked: p.blocked }));
  return (
    <ChartCard title="Blocks by defence layer" subtitle="Where in the pipeline requests were stopped"
      table={{ columns: ["Layer", "Blocked"], rows: byLayer.map((d) => [d.name, d.blocked]) }}>
      {!anyBlocked ? <EmptyChart text="No blocked requests in this window." /> : (
        <ResponsiveContainer width="100%" height={200}>
          <BarChart data={byLayer} margin={{ left: 0, right: 8, top: 8, bottom: 4 }}>
            <CartesianGrid {...GRID} />
            <XAxis dataKey="name" interval={0} {...AXIS} tick={{ ...AXIS.tick, fontSize: 11 }} />
            <YAxis allowDecimals={false} width={36} {...AXIS} />
            <Tooltip cursor={{ fill: "rgba(11,11,11,0.04)" }} />
            <Bar dataKey="blocked" name="Blocked" fill={SERIES_COLORS[0]} radius={[4, 4, 0, 0]} barSize={28} />
          </BarChart>
        </ResponsiveContainer>
      )}
      {profiles.length > 0 && (
        <>
          <h4 className="chart-subhead">Requests by security profile</h4>
          <ResponsiveContainer width="100%" height={140}>
            <BarChart data={profiles} layout="vertical" margin={{ left: 8, right: 16, top: 0, bottom: 0 }}>
              <XAxis type="number" allowDecimals={false} {...AXIS} />
              <YAxis type="category" dataKey="name" width={72} {...AXIS} />
              <Tooltip cursor={{ fill: "rgba(11,11,11,0.04)" }} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Bar dataKey="allowed" name="Not blocked" stackId="p" fill={SERIES_COLORS[0]} stroke="#ffffff" strokeWidth={2} />
              <Bar dataKey="blocked" name="Blocked" stackId="p" fill={SERIES_COLORS[1]} stroke="#ffffff" strokeWidth={2} radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </>
      )}
    </ChartCard>
  );
}
