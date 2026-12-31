import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { SERIES_COLORS } from "../../../models/constants";
import type { MetricsSummary } from "../../../models/types";
import { AXIS, ChartCard, EmptyChart, GRID, pct } from "./ChartCard";

export function RoleChart({ summary }: { summary: MetricsSummary }) {
  const order = ["student", "staff", "admin", "anonymous"];
  const data = Object.entries(summary.audit.by_role)
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => (order.indexOf(a.name) + 99 * Number(!order.includes(a.name))) - (order.indexOf(b.name) + 99 * Number(!order.includes(b.name))));
  const r = summary.rbac;
  return (
    <ChartCard title="Audit events by role"
      subtitle={`RBAC denial rate ${pct(r.denial_rate)} (${r.denied} / ${r.allowed + r.denied}) · IDOR (ownership) denials ${r.ownership_denials}`}
      table={{ columns: ["Role", "Audit events", "RBAC denials"], rows: data.map((d) => [d.name, d.count, (r.denied_by_role as Record<string, number | undefined>)[d.name] ?? 0]) }}>
      {data.length === 0 ? <EmptyChart /> : (
        <ResponsiveContainer width="100%" height={200}>
          <BarChart data={data} margin={{ left: 0, right: 8, top: 8, bottom: 4 }}>
            <CartesianGrid {...GRID} />
            <XAxis dataKey="name" {...AXIS} />
            <YAxis allowDecimals={false} width={40} {...AXIS} />
            <Tooltip cursor={{ fill: "rgba(11,11,11,0.04)" }} />
            <Bar dataKey="count" name="Audit events" fill={SERIES_COLORS[0]} radius={[4, 4, 0, 0]} barSize={28} />
          </BarChart>
        </ResponsiveContainer>
      )}
    </ChartCard>
  );
}
