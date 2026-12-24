"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "next/navigation";
import { use } from "react";
import { AgentDialog } from "@/components/agent-form";
import { Ranked, RiskChart } from "@/components/charts/charts";
import { Async, Cell, Code, DecisionTag, Empty, Facts, FormError, LevelTag, PageHeader, Panel, Row, StateTag, Table, Tag, TextLink, Time } from "@/components/common";
import { More } from "@/components/more";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, type S } from "@/lib/api";
import { ms, number, words } from "@/lib/format";
import { usePages } from "@/lib/pages";
import { useSession } from "@/lib/session";
import { pythonSnippet, typescriptSnippet } from "@/lib/snippets";

function Activity({ id }: { id: string }) {
  const q = useQuery({ queryKey: ["agent", id, "activity"], queryFn: () => api<S["AgentActivity"]>(`/agents/${id}/activity`), refetchInterval: 15_000 });
  return (
    <Async query={q}>
      {(a) => a.requests === 0 ? <Panel><Empty title="No activity in the last seven days" /></Panel> : (
        <div className="grid gap-4 xl:grid-cols-[2fr_1fr]">
          <Panel title="Risk, last seven days" aside={`${number(a.requests)} requests, ${number(a.blocked)} blocked, ${number(a.pending)} waiting`}><RiskChart data={a.risk_trend} /></Panel>
          <Panel title="Findings">{Object.keys(a.findings).length ? <Ranked label="Findings" items={Object.entries(a.findings).sort((x, y) => y[1] - x[1]).map(([k, v]) => ({ key: k, label: words(k), value: v }))} /> : <Empty title="No findings" />}</Panel>
          {a.usage.length > 0 && (
            <Panel title="Usage by day" flush className="xl:col-span-2">
              <Table label="Usage by day" head={["Day", { label: "Requests", right: true }, { label: "Executed", right: true }, { label: "Blocked", right: true }, { label: "Reported tokens", right: true }]}>
                {a.usage.map((u) => <Row key={u.day}><Cell>{u.day}</Cell><Cell right>{number(u.requests)}</Cell><Cell right>{number(u.executed)}</Cell><Cell right>{number(u.blocked)}</Cell><Cell right>{number(u.tokens)}</Cell></Row>)}
              </Table>
            </Panel>
          )}
        </div>
      )}
    </Async>
  );
}

function History({ id }: { id: string }) {
  const q = usePages<S["RequestOut"]>("requests", "/gateway/requests", { agent_id: id });
  return (
    <Panel flush>
      <Async query={q} isEmpty={(d) => !d.length} empty={<Empty title="This agent has not called the gateway yet" />}>
        {(items) => (
          <Table label="Execution history" head={["Time", "Tool", "Decision", "Status", "Risk", { label: "Gateway", right: true }, { label: "Tool time", right: true }]}>
            {items.map((r) => <Row key={r.id}><Cell><Time iso={r.created_at} absolute /></Cell><Cell mono><TextLink href={`/requests/${r.id}`}>{r.tool_name}</TextLink></Cell><Cell><DecisionTag decision={r.decision} /></Cell><Cell><StateTag state={r.status} /></Cell><Cell><LevelTag level={r.risk_level} score={r.risk_score} /></Cell><Cell right>{ms(r.gateway_ms)}</Cell><Cell right>{ms(r.tool_ms)}</Cell></Row>)}
          </Table>
        )}
      </Async>
      <More query={q} />
    </Panel>
  );
}

function Findings({ id }: { id: string }) {
  const q = usePages<S["EventOut"]>("events", "/events", { agent_id: id });
  return (
    <Panel flush>
      <Async query={q} isEmpty={(d) => !d.length} empty={<Empty title="No security events for this agent" />}>
        {(items) => <Table label="Security events" head={["When", "Severity", "Category", "Finding"]}>{items.map((e) => <Row key={e.id}><Cell><Time iso={e.created_at} /></Cell><Cell><LevelTag level={e.severity} /></Cell><Cell>{words(e.category)}</Cell><Cell><TextLink href={`/requests/${e.request_id}`}>{e.message}</TextLink></Cell></Row>)}</Table>}
      </Async>
      <More query={q} />
    </Panel>
  );
}

function Configuration({ agent }: { agent: S["AgentOut"] }) {
  const tools = useQuery({ queryKey: ["tools"], queryFn: () => api<S["ToolOut"][]>("/tools") });
  const policies = useQuery({ queryKey: ["policies"], queryFn: () => api<S["PolicyOut"][]>("/policies") });
  const granted = (tools.data ?? []).filter((t) => agent.tools?.some((g) => g.tool_id === t.id));
  const applied = (policies.data ?? []).filter((p) => p.applies_to_all || agent.policy_ids?.includes(p.id));
  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Panel title="Configuration">
        <Facts items={[["Description", agent.description || "none"], ["Framework", agent.framework], ["Environment", words(agent.environment ?? "")], ["Risk threshold", agent.risk_threshold?.toFixed(2)], ["Per minute", number(agent.rate_limit_per_minute ?? 0)], ["Requests per day", agent.daily_request_limit ? number(agent.daily_request_limit) : "no limit"], ["Tokens per day", agent.daily_token_budget ? number(agent.daily_token_budget) : "no limit"], ["Registered", <Time key="c" iso={agent.created_at} absolute />], ["ID", <code key="i" className="font-mono text-xs break-all">{agent.id}</code>]]} />
      </Panel>
      <Panel title="Allowed tools">{granted.length ? <ul className="space-y-2">{granted.map((t) => <li key={t.id} className="flex items-center justify-between gap-2"><code className="font-mono text-xs">{t.name}</code><LevelTag level={t.risk ?? "low"} /></li>)}</ul> : <Empty title="No tools granted">Every call is denied until you grant one.</Empty>}</Panel>
      <Panel title="Policies">{applied.length ? <ul className="space-y-2">{applied.map((p) => <li key={p.id} className="flex items-center justify-between gap-2"><TextLink href={`/policies/${p.id}`}>{p.name}</TextLink><span className="flex gap-1">{p.applies_to_all && <Tag>all agents</Tag>}<StateTag state={p.status} /></span></li>)}</ul> : <Empty title="No policies assigned">Tool grants, detectors and the risk threshold still apply.</Empty>}</Panel>
    </div>
  );
}

export default function AgentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const { can } = useSession();
  const client = useQueryClient();
  const router = useRouter();
  const q = useQuery({ queryKey: ["agent", id], queryFn: () => api<S["AgentOut"]>(`/agents/${id}`) });
  const refresh = () => client.invalidateQueries({ predicate: (x) => ["agent", "agents"].includes(String(x.queryKey[0])) });
  const toggle = useMutation({ mutationFn: (status: string) => api(`/agents/${id}`, { method: "PATCH", body: { status } }), onSuccess: refresh });
  const remove = useMutation({ mutationFn: () => api(`/agents/${id}`, { method: "DELETE" }), onSuccess: () => { client.removeQueries({ queryKey: ["agent", id] }); router.push("/agents"); } });
  return (
    <Async query={q} rows={8}>
      {(a) => (
        <>
          <PageHeader title={a.name} description={<span className="font-mono text-xs">{a.slug}</span>}>
            <StateTag state={a.status} />
            {can("agents:write") && (
              <>
                <Button size="sm" variant="outline" disabled={toggle.isPending} onClick={() => toggle.mutate(a.status === "active" ? "suspended" : "active")}>{a.status === "active" ? "Suspend" : "Reactivate"}</Button>
                <AgentDialog agent={a}><Button size="sm" variant="outline">Edit</Button></AgentDialog>
                <Dialog>
                  <DialogTrigger asChild><Button size="sm" variant="ghost">Delete</Button></DialogTrigger>
                  <DialogContent>
                    <DialogHeader><DialogTitle>Delete {a.name}?</DialogTitle><DialogDescription>Its API keys stop working at once. Request history and audit events are kept.</DialogDescription></DialogHeader>
                    <FormError error={remove.error} />
                    <DialogFooter><DialogClose asChild><Button variant="outline">Keep agent</Button></DialogClose><Button variant="destructive" disabled={remove.isPending} onClick={() => remove.mutate()}>Delete agent</Button></DialogFooter>
                  </DialogContent>
                </Dialog>
              </>
            )}
          </PageHeader>
          <Tabs defaultValue="activity">
            <TabsList><TabsTrigger value="activity">Activity</TabsTrigger><TabsTrigger value="history">History</TabsTrigger><TabsTrigger value="events">Security events</TabsTrigger><TabsTrigger value="config">Configuration</TabsTrigger><TabsTrigger value="connect">Connect</TabsTrigger></TabsList>
            <TabsContent value="activity" className="mt-3"><Activity id={id} /></TabsContent>
            <TabsContent value="history" className="mt-3"><History id={id} /></TabsContent>
            <TabsContent value="events" className="mt-3"><Findings id={id} /></TabsContent>
            <TabsContent value="config" className="mt-3"><Configuration agent={a} /></TabsContent>
            <TabsContent value="connect" className="mt-3 grid gap-4 xl:grid-cols-2"><Panel title="Python"><Code>{pythonSnippet(a.slug)}</Code></Panel><Panel title="TypeScript"><Code>{typescriptSnippet(a.slug)}</Code></Panel></TabsContent>
          </Tabs>
        </>
      )}
    </Async>
  );
}
