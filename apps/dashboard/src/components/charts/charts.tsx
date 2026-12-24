"use client";

import { useState } from "react";
import { Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { S } from "@/lib/api";
import { ms, number, words } from "@/lib/format";

const AXIS = { stroke: "var(--muted-foreground)", fontSize: 11, tickLine: false, axisLine: false } as const;
/** Stacking order and colours are fixed per decision, so filters never repaint a series. */
const DECISIONS = [
  ["allow", "Allowed", "var(--allow)"],
  ["redact", "Redacted", "var(--redact)"],
  ["require_approval", "Needs approval", "var(--approval)"],
  ["block", "Blocked", "var(--block)"],
] as const;

interface TipItem { name?: unknown; value?: unknown; color?: string }
function Tip({ active, payload, label, format = (v) => number(v), title }: { active?: boolean; payload?: readonly TipItem[]; label?: unknown; format?: (v: number) => string; title?: (l: string) => string }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="bg-popover rounded-md border px-2.5 py-2 text-xs shadow-md">
      <p className="text-muted-foreground mb-1">{title ? title(String(label)) : String(label)}</p>
      {payload.map((p) => (
        <p key={String(p.name)} className="flex items-center gap-2">
          <span className="size-2 rounded-[2px]" style={{ background: p.color }} aria-hidden />
          <span className="font-medium tabular-nums">{format(Number(p.value))}</span>
          <span className="text-muted-foreground">{String(p.name)}</span>
        </p>
      ))}
    </div>
  );
}

function WithTable({ children, table, legend }: { children: React.ReactNode; table: React.ReactNode; legend?: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div>
      <div className="mb-3 flex min-h-5 items-center justify-between gap-3">
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">{legend}</div>
        <button type="button" aria-pressed={open} onClick={() => setOpen(!open)} className="text-muted-foreground hover:text-foreground text-xs">{open ? "Show chart" : "Show table"}</button>
      </div>
      {open ? <div className="max-h-56 overflow-auto text-xs">{table}</div> : children}
    </div>
  );
}

function SimpleTable({ head, rows }: { head: string[]; rows: (string | number)[][] }) {
  return (
    <table className="w-full tabular-nums">
      <thead><tr className="text-muted-foreground text-left">{head.map((h) => <th key={h} className="py-1 pr-3 font-medium">{h}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i} className="border-t">{r.map((c, j) => <td key={j} className="py-1 pr-3">{c}</td>)}</tr>)}</tbody>
    </table>
  );
}

export function RequestsChart({ series, range }: { series: S["SeriesPoint"][]; range: string }) {
  const tick = (iso: string) =>
    new Date(iso).toLocaleString("en-GB", range === "1h" || range === "24h" ? { hour: "2-digit", minute: "2-digit" } : { day: "2-digit", month: "short" });
  const shown = DECISIONS.filter(([k]) => series.some((p) => (p[k] ?? 0) > 0));
  return (
    <WithTable
      legend={shown.map(([k, label, color]) => (
        <span key={k} className="flex items-center gap-1.5"><span className="size-2.5 rounded-[2px]" style={{ background: color }} aria-hidden />{label}</span>
      ))}
      table={<SimpleTable head={["From", ...DECISIONS.map((d) => d[1])]} rows={series.map((p) => [tick(p.at), ...DECISIONS.map(([k]) => p[k] ?? 0)])} />}
    >
      <div className="h-56" role="img" aria-label="Requests over time, stacked by decision">
        <ResponsiveContainer>
          <BarChart data={series} barCategoryGap="18%" margin={{ left: -18, right: 4, top: 4 }}>
            <CartesianGrid vertical={false} stroke="var(--grid)" />
            <XAxis dataKey="at" tickFormatter={tick} minTickGap={36} {...AXIS} />
            <YAxis allowDecimals={false} {...AXIS} />
            <Tooltip cursor={{ fill: "var(--accent)" }} content={(p) => <Tip {...p} title={(l) => new Date(l).toLocaleString("en-GB")} />} />
            {shown.map(([k, label, color]) => (
              <Bar key={k} dataKey={k} name={label} stackId="d" fill={color} stroke="var(--card)" strokeWidth={1} maxBarSize={22} radius={2} isAnimationActive={false} />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
    </WithTable>
  );
}

export function LatencyChart({ data }: { data: { bucket: string; count: number }[] }) {
  return (
    <WithTable legend={<span className="text-muted-foreground">Requests per gateway-time bucket, in ms</span>} table={<SimpleTable head={["Milliseconds", "Requests"]} rows={data.map((d) => [d.bucket, number(d.count)])} />}>
      <div className="h-56" role="img" aria-label="Distribution of gateway latency">
        <ResponsiveContainer>
          <BarChart data={data} barCategoryGap={2} margin={{ left: -18, right: 4, top: 4 }}>
            <CartesianGrid vertical={false} stroke="var(--grid)" />
            <XAxis dataKey="bucket" interval={0} {...AXIS} fontSize={10} />
            <YAxis allowDecimals={false} {...AXIS} />
            <Tooltip cursor={{ fill: "var(--accent)" }} content={(p) => <Tip {...p} title={(l) => `${l} ms`} />} />
            <Bar dataKey="count" name="Requests" fill="var(--redact)" radius={[4, 4, 0, 0]} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </WithTable>
  );
}

export function RiskChart({ data }: { data: S["RiskPoint"][] }) {
  const tick = (iso: string) => new Date(iso).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
  return (
    <WithTable legend={<span className="text-muted-foreground">Average risk score per hour</span>} table={<SimpleTable head={["Hour", "Average", "Highest", "Requests"]} rows={data.map((d) => [tick(d.at), d.average.toFixed(2), d.maximum.toFixed(2), d.requests])} />}>
      <div className="h-48" role="img" aria-label="Average risk score per hour">
        <ResponsiveContainer>
          <LineChart data={data} margin={{ left: -18, right: 8, top: 4 }}>
            <CartesianGrid vertical={false} stroke="var(--grid)" />
            <XAxis dataKey="at" tickFormatter={tick} minTickGap={48} {...AXIS} />
            <YAxis domain={[0, 1]} ticks={[0, 0.25, 0.5, 0.75, 1]} {...AXIS} />
            <Tooltip content={(p) => <Tip {...p} title={tick} format={(v) => v.toFixed(2)} />} />
            <Line dataKey="average" name="Average risk" stroke="var(--redact)" strokeWidth={2} dot={data.length < 3 ? { r: 4, fill: "var(--redact)" } : false} activeDot={{ r: 4 }} isAnimationActive={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>
    </WithTable>
  );
}

const SERIES = ["var(--redact)", "var(--serious)", "var(--allow)"];
/** One measure against concurrency, one line per scenario. */
export function ConcurrencyChart({ rows, names, unit }: { rows: Record<string, number>[]; names: string[]; unit: "ms" | "rps" }) {
  const format = (v: number) => (unit === "ms" ? ms(v) : `${number(Math.round(v))}/s`);
  return (
    <WithTable
      legend={names.map((n, i) => <span key={n} className="flex items-center gap-1.5"><span className="h-0.5 w-3.5" style={{ background: SERIES[i] }} aria-hidden />{words(n)}</span>)}
      table={<SimpleTable head={["Agents", ...names.map(words)]} rows={rows.map((r) => [r.concurrency ?? 0, ...names.map((n) => (r[n] === undefined ? "" : format(r[n])))])} />}
    >
      <div className="h-56" role="img" aria-label={`${unit === "ms" ? "Latency" : "Throughput"} against concurrent agents`}>
        <ResponsiveContainer>
          <LineChart data={rows} margin={{ left: -10, right: 8, top: 4 }}>
            <CartesianGrid vertical={false} stroke="var(--grid)" />
            <XAxis dataKey="concurrency" {...AXIS} />
            <YAxis {...AXIS} />
            <Tooltip content={(p) => <Tip {...p} title={(l) => `${l} concurrent agents`} format={format} />} />
            {names.map((n, i) => <Line key={n} dataKey={n} name={words(n)} stroke={SERIES[i]} strokeWidth={2} dot={{ r: 4, fill: SERIES[i], stroke: "var(--card)", strokeWidth: 2 }} isAnimationActive={false} />)}
          </LineChart>
        </ResponsiveContainer>
      </div>
    </WithTable>
  );
}

/** Ranked horizontal bars with the value in text, for nominal categories. */
export function Ranked({ items, format = number, label }: { items: { label: React.ReactNode; key: string; value: number }[]; format?: (n: number) => string; label: string }) {
  const max = Math.max(...items.map((i) => i.value), 1e-9);
  return (
    <ul className="space-y-2.5" aria-label={label}>
      {items.map((i) => (
        <li key={i.key}>
          <div className="mb-1 flex justify-between gap-3"><span className="min-w-0 truncate">{i.label}</span><span className="tabular-nums">{format(i.value)}</span></div>
          <div className="bg-muted h-1.5 rounded-full"><div className="bg-redact h-full rounded-full" style={{ width: `${Math.max(1, (i.value / max) * 100)}%` }} /></div>
        </li>
      ))}
    </ul>
  );
}
