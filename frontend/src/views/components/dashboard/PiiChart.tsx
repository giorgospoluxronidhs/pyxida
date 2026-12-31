import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { PII_TYPES, SERIES_COLORS } from "../../../models/constants";
import type { MetricsSummary } from "../../../models/types";
import { AXIS, ChartCard, EmptyChart, GRID, pct } from "./ChartCard";

/** PII entities redacted on input vs output, per type. */
export function PiiChart({ summary }: { summary: MetricsSummary }) {
  const p = summary.pii;
  const data = PII_TYPES.map((t) => ({ name: t, input: p.input_by_type[t] ?? 0, output: p.output_by_type[t] ?? 0 }))
    .filter((d) => d.input > 0 || d.output > 0);
  return (
    <ChartCard title="PII redactions: input vs output"
      subtitle={`${p.input_total} in (${pct(p.input_request_rate)} of requests) · ${p.output_total} out (${pct(p.output_request_rate)} of requests)`}
      table={{ columns: ["Type", "Input", "Output"], rows: data.map((d) => [d.name, d.input, d.output]) }}>
      {data.length === 0 ? <EmptyChart text="No PII redacted in this window." /> : (
        <ResponsiveContainer width="100%" height={220}>
          <BarChart data={data} margin={{ left: 0, right: 8, top: 8, bottom: 4 }} barGap={2}>
            <CartesianGrid {...GRID} />
            <XAxis dataKey="name" interval={0} {...AXIS} tick={{ ...AXIS.tick, fontSize: 11 }} />
            <YAxis allowDecimals={false} width={36} {...AXIS} />
            <Tooltip cursor={{ fill: "rgba(11,11,11,0.04)" }} />
            <Legend wrapperStyle={{ fontSize: 12 }} />
            <Bar dataKey="input" name="Input (user)" fill={SERIES_COLORS[0]} radius={[4, 4, 0, 0]} barSize={14} />
            <Bar dataKey="output" name="Output (model)" fill={SERIES_COLORS[1]} radius={[4, 4, 0, 0]} barSize={14} />
          </BarChart>
        </ResponsiveContainer>
      )}
    </ChartCard>
  );
}
