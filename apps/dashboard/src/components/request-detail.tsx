"use client";

import { useQuery } from "@tanstack/react-query";
import { Async, DecisionTag, Facts, Json, LevelTag, StateTag, Tag, TextLink, Time } from "@/components/common";
import { Trace } from "@/components/trace";
import { api, type S } from "@/lib/api";
import { ms, words } from "@/lib/format";

const Section = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <section className="border-t py-4 first:border-0 first:pt-0"><h3 className="mb-2.5 font-medium">{title}</h3>{children}</section>
);

export function Findings({ items }: { items: Pick<S["Finding"], "category" | "rule" | "severity" | "confidence" | "message" | "location">[] }) {
  if (!items.length) return <p className="text-muted-foreground">No detector or rule reported anything.</p>;
  return (
    <ul className="space-y-2">
      {items.map((f, i) => (
        <li key={i} className="rounded-md border px-3 py-2">
          <div className="flex flex-wrap items-center gap-2"><LevelTag level={f.severity} /><span className="font-medium">{words(f.category)}</span><span className="text-muted-foreground ml-auto text-xs tabular-nums">confidence {f.confidence.toFixed(2)}</span></div>
          <p className="mt-1">{f.message}</p>
          <p className="text-muted-foreground mt-0.5 font-mono text-xs">{f.rule} in {f.location}</p>
        </li>
      ))}
    </ul>
  );
}

export function RiskBreakdown({ risk }: { risk: S["RiskAssessment"] }) {
  return (
    <div>
      <div className="mb-3 flex items-center gap-2"><LevelTag level={risk.level} score={risk.score} /><span className="text-muted-foreground text-xs">A ranking of observable signals, not a probability of attack</span></div>
      <ul className="space-y-1.5">
        {risk.contributions.map((c) => (
          <li key={c.signal} className="grid grid-cols-[1fr_5rem_2.5rem] items-center gap-3">
            <span>{c.explanation}</span>
            <span className="bg-muted h-1.5 rounded-full"><span className="bg-redact block h-full rounded-full" style={{ width: `${Math.max(2, c.contribution * 100)}%` }} /></span>
            <span className="text-right text-xs tabular-nums">{c.contribution.toFixed(2)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function RequestDetail({ id }: { id: string }) {
  const detail = useQuery({ queryKey: ["request", id], queryFn: () => api<S["RequestDetail"]>(`/gateway/requests/${id}`) });
  const trace = useQuery({ queryKey: ["trace", id], queryFn: () => api<S["TraceOut"]>(`/gateway/requests/${id}/trace`) });
  return (
    <Async query={detail} rows={8}>
      {(r) => (
        <div>
          <Section title="Decision">
            <div className="mb-3 flex flex-wrap items-center gap-2"><DecisionTag decision={r.decision} /><StateTag state={r.status} /></div>
            <p className="mb-3">{words(r.reason)}</p>
            <Facts items={[
              ["Agent", r.agent_id ? <TextLink key="a" href={`/agents/${r.agent_id}`}>{r.agent_name}</TextLink> : r.agent_name],
              ["Tool", <code key="t" className="font-mono text-xs">{r.tool_name}</code>],
              ["Environment", words(r.environment)],
              ["Mode", r.mode === "execute" ? "Executed by the gateway" : "Evaluated for an external tool"],
              ["Session", r.session_id ?? "none"],
              ["Gateway time", ms(r.processing_time_ms)],
              ["Tool time", ms(r.tool_time_ms)],
              ["Received", <Time key="r" iso={r.created_at} absolute />],
              ["Request ID", <code key="i" className="font-mono text-xs break-all">{r.request_id}</code>],
              ...(r.approval ? [["Approval", <TextLink key="p" href="/approvals">{words(r.approval.status)}</TextLink>] as [string, React.ReactNode]] : []),
            ]} />
          </Section>
          <Section title="Lifecycle"><Async query={trace} rows={3}>{(t) => <Trace trace={t} />}</Async></Section>
          <Section title="Risk"><RiskBreakdown risk={r.risk} /></Section>
          <Section title="Findings"><Findings items={r.findings} /></Section>
          {r.matched_policies.length > 0 && (
            <Section title="Matched policies">
              <ul className="space-y-1.5">
                {r.matched_policies.map((m) => <li key={m.policy_id + m.rule_id} className="flex flex-wrap items-center gap-2"><DecisionTag decision={m.action} /><TextLink href={`/policies/${m.policy_id}`}>{m.policy_name}</TextLink><Tag>v{m.version}</Tag><span className="text-muted-foreground">{m.reason}</span></li>)}
              </ul>
            </Section>
          )}
          <Section title="Arguments, redacted"><Json value={r.arguments} /></Section>
          <Section title="Response, redacted">{r.error && <p className="text-block-ink mb-2">{words(r.error)}</p>}{r.output === null || r.output === undefined ? <p className="text-muted-foreground">No output was returned to the agent.</p> : <Json value={r.output} />}</Section>
          {r.detector_version && <p className="text-muted-foreground text-xs break-all">Detector {r.detector_version}. Risk engine {r.risk.version}.</p>}
        </div>
      )}
    </Async>
  );
}
