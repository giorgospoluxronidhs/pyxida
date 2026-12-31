import type { ReactNode } from "react";

export interface DataTable {
  columns: string[];
  rows: (string | number)[][];
}

/** Card with a titled chart and an accessible data-table alternative. */
export function ChartCard({ title, subtitle, children, table, className }: {
  title: string; subtitle?: string; children: ReactNode; table?: DataTable; className?: string;
}) {
  return (
    <section className={`card chart-card ${className ?? ""}`}>
      <header className="card-head">
        <h3>{title}</h3>
        {subtitle && <p className="muted small">{subtitle}</p>}
      </header>
      <div className="chart-body">{children}</div>
      {table && table.rows.length > 0 && (
        <details className="chart-table">
          <summary>Data table</summary>
          <table className="table table-compact">
            <thead><tr>{table.columns.map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
            <tbody>
              {table.rows.map((r, i) => <tr key={i}>{r.map((v, j) => <td key={j}>{v}</td>)}</tr>)}
            </tbody>
          </table>
        </details>
      )}
    </section>
  );
}

export function EmptyChart({ text = "No data in this window." }: { text?: string }) {
  return <div className="chart-empty muted">{text}</div>;
}

export const pct = (v: number | null | undefined, digits = 1) =>
  v === null || v === undefined || Number.isNaN(v) ? "—" : `${(v * 100).toFixed(digits)}%`;

export const AXIS = { stroke: "#c2c2c2", tick: { fill: "#666666", fontSize: 12 } } as const;
export const GRID = { stroke: "#e7e7e7", strokeDasharray: "0", vertical: false } as const;
