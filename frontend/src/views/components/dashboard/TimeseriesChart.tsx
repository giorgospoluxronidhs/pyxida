import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { SERIES_COLORS } from "../../../models/constants";
import type { Timeseries } from "../../../models/types";
import { AXIS, ChartCard, EmptyChart, GRID } from "./ChartCard";

function fmtTs(iso: string, bucket: Timeseries["bucket"]): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  if (bucket === "day") return d.toLocaleDateString([], { month: "short", day: "numeric" });
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export function TimeseriesChart({ ts }: { ts: Timeseries }) {
  const data = ts.points.map((p) => ({ ...p, label: fmtTs(p.ts, ts.bucket) }));
  return (
    <ChartCard title={`Requests over time (per ${ts.bucket})`} className="span-2"
      table={{ columns: ["Time", "Total", "Blocked", "Redacted", "PII in", "PII out"],
        rows: data.map((p) => [p.label, p.total, p.blocked, p.redacted, p.pii_in, p.pii_out]) }}>
      {data.length === 0 ? <EmptyChart /> : (
        <ResponsiveContainer width="100%" height={240}>
          <LineChart data={data} margin={{ left: 0, right: 16, top: 8, bottom: 4 }}>
            <CartesianGrid {...GRID} />
            <XAxis dataKey="label" minTickGap={24} {...AXIS} />
            <YAxis allowDecimals={false} width={40} {...AXIS} />
            <Tooltip />
            <Legend wrapperStyle={{ fontSize: 12 }} />
            <Line type="monotone" dataKey="total" name="Total" stroke={SERIES_COLORS[0]} strokeWidth={2} dot={false} activeDot={{ r: 4 }} />
            <Line type="monotone" dataKey="blocked" name="Blocked" stroke={SERIES_COLORS[1]} strokeWidth={2} dot={false} activeDot={{ r: 4 }} />
            <Line type="monotone" dataKey="redacted" name="Redacted" stroke={SERIES_COLORS[2]} strokeWidth={2} dot={false} activeDot={{ r: 4 }} />
          </LineChart>
        </ResponsiveContainer>
      )}
    </ChartCard>
  );
}
