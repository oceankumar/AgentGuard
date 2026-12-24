"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useState } from "react";
import { LatencyChart, Ranked, RequestsChart } from "@/components/charts/charts";
import { Async, Cell, DecisionTag, Empty, LevelTag, PageHeader, Panel, Row, Select, Table, TextLink, Time } from "@/components/common";
import { Button } from "@/components/ui/button";
import { api, query, type S } from "@/lib/api";
import { ms, number, percent, words } from "@/lib/format";
import { cn } from "@/lib/utils";

const RANGES = [{ value: "1h", label: "Last hour" }, { value: "24h", label: "Last 24 hours" }, { value: "7d", label: "Last 7 days" }, { value: "30d", label: "Last 30 days" }];

function Stat({ label, value, note, href, tone }: { label: string; value: string; note?: string; href?: string; tone?: string }) {
  const body = (
    <>
      <p className="text-muted-foreground text-xs">{label}</p>
      <p className={cn("mt-1 text-xl font-semibold tracking-tight tabular-nums", tone)}>{value}</p>
      <p className="text-muted-foreground mt-0.5 min-h-4 text-xs">{note}</p>
    </>
  );
  const cls = "bg-card block px-4 py-3";
  return href ? <Link href={href} className={cn(cls, "hover:bg-accent/60")}>{body}</Link> : <div className={cls}>{body}</div>;
}

export default function OverviewPage() {
  const [range, setRange] = useState("24h");
  const [environment, setEnvironment] = useState("all");
  const q = query({ range, environment });
  const overview = useQuery({ queryKey: ["analytics", "overview", q], queryFn: () => api<S["Overview"]>(`/analytics/overview${q}`), refetchInterval: 15_000 });
  const latency = useQuery({ queryKey: ["analytics", "latency", q], queryFn: () => api<S["Latency"]>(`/analytics/latency${q}`), refetchInterval: 15_000 });
  const security = useQuery({ queryKey: ["analytics", "security", q], queryFn: () => api<S["SecurityStats"]>(`/analytics/security${q}`), refetchInterval: 15_000 });
  const recent = useQuery({ queryKey: ["requests", "flagged", environment], queryFn: () => api<S["Page_RequestOut_"]>(`/gateway/requests${query({ decision: "block", environment, limit: 6 })}`), refetchInterval: 15_000 });
  const share = (n: number, total: number) => (total ? `${percent(n / total)} of requests` : undefined);

  return (
    <>
      <PageHeader title="Overview">
        <Select label="Environment" value={environment} onChange={setEnvironment} options={[{ value: "all", label: "All environments" }, "development", "staging", "production"]} />
        <Select label="Date range" value={range} onChange={setRange} options={RANGES} />
      </PageHeader>
      <Async query={overview} rows={8}>
        {(o) => (
          <div className="space-y-4">
            <div className="bg-border grid grid-cols-2 gap-px overflow-hidden rounded-lg border sm:grid-cols-3 xl:grid-cols-5">
              <Stat label="Requests evaluated" value={number(o.total)} />
              <Stat label="Allowed" value={number(o.allowed + o.redacted)} note={o.redacted ? `${number(o.redacted)} with redaction` : share(o.allowed, o.total)} />
              <Stat label="Blocked" value={number(o.blocked)} note={share(o.blocked, o.total)} tone={o.blocked ? "text-block-ink" : undefined} />
              <Stat label="Waiting for approval" value={number(o.pending_approvals)} note={`${number(o.approval_required)} required approval`} href="/approvals" tone={o.pending_approvals ? "text-approval-ink" : undefined} />
              <Stat label="Open incidents" value={number(o.open_incidents)} href="/incidents" />
              <Stat label="Median gateway time" value={ms(o.p50_ms)} note="Excludes the tool itself" />
              <Stat label="P95 gateway time" value={ms(o.p95_ms)} />
              <Stat label="Sensitive data findings" value={number(o.sensitive_findings)} href="/events" />
              <Stat label="Active agents" value={number(o.active_agents)} note={`of ${number(o.registered_agents)} registered`} href="/agents" />
              <Stat label="Block rate" value={o.total ? percent(o.blocked / o.total) : "n/a"} />
            </div>
            {o.total === 0 ? (
              <Panel><Empty title="No requests in this period" action={<Button asChild size="sm"><Link href="/playground">Send a test request</Link></Button>}>Connect an agent with an SDK, or send a request from the playground. Charts appear once there is real traffic.</Empty></Panel>
            ) : (
              <>
                <div className="grid gap-4 xl:grid-cols-[2fr_1fr]">
                  <Panel title="Requests over time"><RequestsChart series={o.series} range={range} /></Panel>
                  <Panel title="Findings by category">
                    <Async query={security} isEmpty={(s) => !Object.keys(s.categories).length} empty={<Empty title="No findings">Nothing suspicious in this period.</Empty>}>
                      {(s) => <Ranked label="Findings by category" items={Object.entries(s.categories).map(([k, v]) => ({ key: k, label: words(k), value: v }))} />}
                    </Async>
                  </Panel>
                </div>
                <div className="grid gap-4 xl:grid-cols-[2fr_1fr]">
                  <Panel title="Gateway latency" aside={latency.data && `p50 ${ms(latency.data.p50_ms)}, p95 ${ms(latency.data.p95_ms)}, p99 ${ms(latency.data.p99_ms)}`}>
                    <Async query={latency}>{(l) => <LatencyChart data={l.histogram as { bucket: string; count: number }[]} />}</Async>
                  </Panel>
                  <Panel title="Busiest agents">
                    <Ranked label="Requests per agent" items={o.top_agents.map((a) => ({ key: a.agent_id ?? a.name, value: a.requests, label: a.agent_id ? <TextLink href={`/agents/${a.agent_id}`}>{a.name}</TextLink> : a.name }))} />
                  </Panel>
                </div>
              </>
            )}
            <Panel title="Recently blocked" flush aside={<Link className="hover:text-foreground" href="/monitor">Open live monitor</Link>}>
              <Async query={recent} isEmpty={(d) => !d.items.length} empty={<Empty title="Nothing has been blocked" />}>
                {(d) => (
                  <Table label="Recently blocked requests" head={["When", "Agent", "Tool", "Decision", "Risk", "Reason"]}>
                    {d.items.map((r) => (
                      <Row key={r.id}>
                        <Cell><Time iso={r.created_at} /></Cell>
                        <Cell>{r.agent_name}</Cell>
                        <Cell mono><TextLink href={`/requests/${r.id}`}>{r.tool_name}</TextLink></Cell>
                        <Cell><DecisionTag decision={r.decision} /></Cell>
                        <Cell><LevelTag level={r.risk_level} score={r.risk_score} /></Cell>
                        <Cell className="text-muted-foreground max-w-md truncate">{r.reason}</Cell>
                      </Row>
                    ))}
                  </Table>
                )}
              </Async>
            </Panel>
          </div>
        )}
      </Async>
    </>
  );
}
