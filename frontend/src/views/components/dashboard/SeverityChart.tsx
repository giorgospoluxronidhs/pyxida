import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { SEVERITIES, SEVERITY_COLORS } from "../../../models/constants";
import type { MetricsSummary } from "../../../models/types";
import { AXIS, ChartCard, EmptyChart, GRID } from "./ChartCard";

export function SeverityChart({ summary }: { summary: MetricsSummary }) {
  const data = SEVERITIES.map((s) => ({ name: s, count: summary.audit.by_severity[s] ?? 0 }));
  return (
    <ChartCard title="Audit events by severity" subtitle={`${summary.audit.total} audit events in window`}
      table={{ columns: ["Severity", "Events"], rows: data.map((d) => [d.name, d.count]) }}>
      {summary.audit.total === 0 ? <EmptyChart /> : (
        <ResponsiveContainer width="100%" height={200}>
          <BarChart data={data} margin={{ left: 0, right: 8, top: 8, bottom: 4 }}>
            <CartesianGrid {...GRID} />
            <XAxis dataKey="name" {...AXIS} />
            <YAxis allowDecimals={false} width={40} {...AXIS} />
            <Tooltip cursor={{ fill: "rgba(11,11,11,0.04)" }} />
            <Bar dataKey="count" name="Events" radius={[4, 4, 0, 0]} barSize={28}>
              {data.map((d) => <Cell key={d.name} fill={SEVERITY_COLORS[d.name]} />)}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      )}
    </ChartCard>
  );
}
