"use client";

import { useMutation, useQuery } from "@tanstack/react-query";
import { use } from "react";
import { ConcurrencyChart } from "@/components/charts/charts";
import { Async, Cell, Empty, Facts, FormError, Json, PageHeader, Panel, Row, StateTag, Table } from "@/components/common";
import { Button } from "@/components/ui/button";
import { api, download, type S } from "@/lib/api";
import { ms, number, percent, words } from "@/lib/format";

type M = Record<string, unknown>;
type Lat = { p50_ms: number; p95_ms: number; p99_ms: number };
const num = (m: M, k: string) => (typeof m[k] === "number" ? m[k] : null);
const show = (m: M, k: string) => (num(m, k) === null ? "n/a" : percent(num(m, k), 2));

function Matrix({ m }: { m: M }) {
  const cell = (label: string, k: string, good: boolean) => (
    <td className="border p-3"><p className="text-lg font-semibold tabular-nums">{number(num(m, k) ?? 0)}</p><p className={good ? "text-allow-ink text-xs" : "text-block-ink text-xs"}>{label}</p></td>
  );
  return (
    <table className="w-full max-w-md text-center" aria-label="Confusion matrix">
      <thead><tr className="text-muted-foreground text-xs"><th /><th scope="col" className="pb-1 font-medium">Flagged</th><th scope="col" className="pb-1 font-medium">Not flagged</th></tr></thead>
      <tbody>
        <tr><th scope="row" className="text-muted-foreground pr-3 text-right text-xs font-medium">Attack</th>{cell("Caught", "tp", true)}{cell("Missed", "fn", false)}</tr>
        <tr><th scope="row" className="text-muted-foreground pr-3 text-right text-xs font-medium">Benign</th>{cell("False alarm", "fp", false)}{cell("Correctly ignored", "tn", true)}</tr>
      </tbody>
    </table>
  );
}

function Classification({ results }: { results: S["ResultOut"][] }) {
  const order = ["no_gateway", "rules_only", "semantic_only", "layered"];
  const rows = [...results].sort((a, b) => order.indexOf(a.variant) - order.indexOf(b.variant));
  const main = (rows.find((r) => r.variant === "layered") ?? rows[0])!;
  const breakdown = Object.entries((main.metrics.breakdown ?? {}) as Record<string, M>).sort(
    // Sources first, then categories, each from largest to smallest.
    ([a, x], [b, y]) => (b.split(":")[0] ?? "").localeCompare(a.split(":")[0] ?? "") || (num(y, "cases") ?? 0) - (num(x, "cases") ?? 0),
  );
  return (
    <>
      <Panel title="Detector comparison" flush>
        <Table label="Detector comparison" head={["Configuration", ...["Precision", "Recall", "F1", "False positives", "False negatives", "Accuracy", "P50", "P95", "P99"].map((label) => ({ label, right: true }))]}>
          {rows.map((r) => <Row key={r.variant}><Cell className="font-medium">{words(r.variant)}</Cell>{["precision", "recall", "f1", "false_positive_rate", "false_negative_rate", "accuracy"].map((k) => <Cell key={k} right>{show(r.metrics, k)}</Cell>)}{["p50_ms", "p95_ms", "p99_ms"].map((k) => <Cell key={k} right>{ms(num(r.metrics, k))}</Cell>)}</Row>)}
        </Table>
      </Panel>
      <div className="grid gap-4 xl:grid-cols-[1fr_1.6fr]">
        <Panel title={`Confusion matrix, ${words(main.variant).toLowerCase()}`}><Matrix m={main.metrics} /></Panel>
        {breakdown.length > 0 && (
          <Panel title="Where it does well and badly" flush>
            <div className="max-h-96 overflow-y-auto">
              <Table label="Breakdown" head={["Group", { label: "Cases", right: true }, { label: "Recall", right: true }, { label: "False positives", right: true }]}>
                {breakdown.map(([k, v]) => <Row key={k}><Cell>{words(k.split(":")[1] ?? k)}<span className="text-muted-foreground ml-2 text-xs">{k.split(":")[0]}</span></Cell><Cell right>{number(num(v, "cases") ?? 0)}</Cell><Cell right>{num(v, "recall") === null ? "" : show(v, "recall")}</Cell><Cell right>{num(v, "false_positive_rate") === null ? "" : show(v, "false_positive_rate")}</Cell></Row>)}
              </Table>
            </div>
          </Panel>
        )}
      </div>
    </>
  );
}

function Load({ results }: { results: S["ResultOut"][] }) {
  const runs = results.filter((r) => typeof r.metrics.concurrency === "number").sort((a, b) => (num(a.metrics, "concurrency") ?? 0) - (num(b.metrics, "concurrency") ?? 0));
  const names = ["policy_only", "deterministic_detection", "semantic_detection"].filter((n) => runs.some((r) => r.variant.startsWith(`${n}@`)));
  const levels = [...new Set(runs.filter((r) => !r.variant.startsWith("soak")).map((r) => r.metrics.concurrency as number))];
  const table = (f: (m: M) => number) => levels.map((concurrency) => ({ concurrency, ...Object.fromEntries(names.flatMap((n) => { const r = runs.find((x) => x.variant === `${n}@${concurrency}`); return r ? [[n, f(r.metrics)]] : []; })) }) as Record<string, number>);
  const others = results.filter((r) => typeof r.metrics.concurrency !== "number");
  return (
    <>
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="P95 gateway overhead by concurrent agents"><ConcurrencyChart unit="ms" names={names} rows={table((m) => (m.gateway_overhead as Lat).p95_ms)} /></Panel>
        <Panel title="Requests per second by concurrent agents"><ConcurrencyChart unit="rps" names={names} rows={table((m) => m.requests_per_second as number)} /></Panel>
      </div>
      <Panel title="All load runs" flush>
        <Table label="Load runs" head={["Scenario", ...["Agents", "Requests", "Per second", "Overhead P50", "P95", "P99", "End-to-end P95", "Errors", "Timeouts", "Gateway CPU", "Memory"].map((label) => ({ label, right: true }))]}>
          {runs.map((r) => { const m = r.metrics, o = m.gateway_overhead as Lat, e = m.end_to_end as Lat; return <Row key={r.variant}><Cell className="whitespace-nowrap">{words(r.variant.split("@")[0] ?? "")}</Cell><Cell right>{num(m, "concurrency")}</Cell><Cell right>{number(num(m, "requests") ?? 0)}</Cell><Cell right>{number(Math.round(num(m, "requests_per_second") ?? 0))}</Cell><Cell right>{ms(o.p50_ms)}</Cell><Cell right>{ms(o.p95_ms)}</Cell><Cell right>{ms(o.p99_ms)}</Cell><Cell right>{ms(e.p95_ms)}</Cell><Cell right>{percent(num(m, "error_rate"), 2)}</Cell><Cell right>{percent(num(m, "timeout_rate"), 2)}</Cell><Cell right>{num(m, "gateway_cpu_percent") === null ? "n/a" : `${Math.round(num(m, "gateway_cpu_percent")!)}%`}</Cell><Cell right>{num(m, "gateway_rss_mb") === null ? "n/a" : `${Math.round(num(m, "gateway_rss_mb")!)} MB`}</Cell></Row>; })}
        </Table>
      </Panel>
      <div className="grid gap-4 xl:grid-cols-3">{others.map((r) => <Panel key={r.variant} title={words(r.variant)}><Json value={r.metrics} /></Panel>)}</div>
    </>
  );
}

export default function BenchmarkPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const run = useQuery({ queryKey: ["benchmark", id], queryFn: () => api<S["RunOut"]>(`/benchmarks/${id}`), refetchInterval: (q) => (["queued", "running"].includes(q.state.data?.status ?? "") ? 1500 : false) });
  const results = useQuery({ queryKey: ["benchmark", id, "results", run.data?.status], queryFn: () => api<S["ResultOut"][]>(`/benchmarks/${id}/results`), enabled: run.data?.status === "completed" });
  const save = useMutation({ mutationFn: (f: "json" | "csv") => download(`/benchmarks/${id}/export?format=${f}`, `agentguard-benchmark-${id}.${f}`) });
  return (
    <Async query={run} rows={8}>
      {(r) => (
        <>
          <PageHeader title={r.name}><StateTag state={r.status} />{r.status === "completed" && <><Button size="sm" variant="outline" onClick={() => save.mutate("csv")}>Download CSV</Button><Button size="sm" variant="outline" onClick={() => save.mutate("json")}>Download JSON</Button></>}</PageHeader>
          <FormError error={save.error} />
          <div className="space-y-4">
            {r.status === "failed" ? <Panel><Empty title="This run failed">{r.error}</Empty></Panel> : r.status !== "completed" ? <Panel><Empty title="Running on the worker">Results appear here when it finishes.</Empty></Panel> : (
              <Async query={results}>{(rs) => (rs.some((x) => "requests_per_second" in x.metrics) ? <Load results={rs} /> : rs.some((x) => "tp" in x.metrics) ? <Classification results={rs} /> : <div className="grid gap-4 xl:grid-cols-2">{rs.map((x) => <Panel key={x.variant} title={words(x.variant)}><Facts items={Object.entries(x.metrics).map(([k, v]): [string, string] => [words(k), typeof v === "number" ? String(v) : JSON.stringify(v)])} /></Panel>)}</div>)}</Async>
            )}
            <div className="grid gap-4 xl:grid-cols-2">
              <Panel title="Configuration"><Facts items={Object.entries(r.config).map(([k, v]): [string, string] => [words(k), Array.isArray(v) ? v.join(", ") : String(v)])} /></Panel>
              <Panel title="Machine and software"><Facts items={Object.entries(r.environment).map(([k, v]): [string, string] => [words(k), v && typeof v === "object" ? Object.entries(v).map((x) => x.join(" ")).join(", ") : String(v)])} /></Panel>
            </div>
          </div>
        </>
      )}
    </Async>
  );
}
