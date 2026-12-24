"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { use, useEffect, useState } from "react";
import { Async, DecisionTag, Field, FormError, PageHeader, Panel, Select, StateTag, Tag, Time } from "@/components/common";
import { type Doc, RuleBuilder } from "@/components/rule-builder";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api, type S } from "@/lib/api";
import { diffLines } from "@/lib/diff";
import { useSession } from "@/lib/session";
import { cn } from "@/lib/utils";

type Policy = S["PolicyDetail"];
interface Valid { document: Doc; source: string }

function Simulator({ source }: { source: string }) {
  const [tool, setTool] = useState("database.write");
  const [environment, setEnvironment] = useState("production");
  const [args, setArgs] = useState('{"resource": "orders", "limit": 5}');
  const [risk, setRisk] = useState("0");
  const run = useMutation({
    mutationFn: async () => {
      let parsed: unknown;
      try { parsed = JSON.parse(args); } catch { throw new Error("Arguments must be valid JSON"); }
      return api<S["SimulationOut"]>("/policies/simulate", { body: { source, tool, environment, arguments: parsed, signals: { risk_score: Number(risk) || 0 } } });
    },
  });
  return (
    <Panel title="Try a request" aside="Uses the draft on the left. Nothing runs.">
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); run.mutate(); }}>
        <Field label="Tool"><Input className="font-mono text-xs" value={tool} onChange={(e) => setTool(e.target.value)} /></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Environment"><Select label="Environment" className="h-9 w-full" value={environment} onChange={setEnvironment} options={["development", "staging", "production"]} /></Field>
          <Field label="Risk score"><Input type="number" min={0} max={1} step={0.05} value={risk} onChange={(e) => setRisk(e.target.value)} /></Field>
        </div>
        <Field label="Arguments"><Textarea rows={3} spellCheck={false} className="font-mono text-xs" value={args} onChange={(e) => setArgs(e.target.value)} /></Field>
        <Button type="submit" size="sm" variant="outline" disabled={run.isPending}>Evaluate</Button>
      </form>
      <div className="mt-4 space-y-2" aria-live="polite">
        <FormError error={run.error} />
        {run.data && !run.error && (
          <>
            <DecisionTag decision={run.data.decision} />
            <p>{run.data.explanation}</p>
            <ul className="space-y-1">{run.data.rules.map((r) => <li key={r.rule_id} className={cn("flex items-center gap-2", !r.matched && "text-muted-foreground")}><Tag tone={r.matched ? "redact" : "neutral"}>{r.matched ? "Matched" : "No match"}</Tag><code className="font-mono text-xs">{r.rule_id}</code>{r.action.replace("_", " ")}</li>)}</ul>
          </>
        )}
      </div>
    </Panel>
  );
}

function Versions({ policy, onRollback, busy, editable }: { policy: Policy; onRollback: (v: number) => void; busy: boolean; editable: boolean }) {
  const q = useQuery({ queryKey: ["policy", policy.id, "versions", policy.latest_version], queryFn: () => api<S["VersionOut"][]>(`/policies/${policy.id}/versions`) });
  const [picked, setPicked] = useState<number | null>(null);
  return (
    <Async query={q}>
      {(vs) => {
        const base = vs.find((v) => v.version === (picked ?? policy.active_version ?? policy.latest_version - 1)) ?? vs.at(-1)!;
        const latest = vs[0]!;
        return (
          <div className="grid gap-4 lg:grid-cols-[16rem_1fr]">
            <ul className="space-y-1">
              {vs.map((v) => (
                <li key={v.version}>
                  <button type="button" aria-pressed={v.version === base.version} onClick={() => setPicked(v.version)} className={cn("w-full rounded-md border px-3 py-2 text-left", v.version === base.version && "border-ring bg-accent")}>
                    <span className="flex items-center justify-between font-medium">Version {v.version}{v.version === policy.active_version && <Tag tone="allow">Enforced</Tag>}</span>
                    <span className="text-muted-foreground block truncate text-xs">{v.note || "No note"}, <Time iso={v.created_at} /></span>
                  </button>
                </li>
              ))}
            </ul>
            <div>
              <div className="mb-2 flex items-center justify-between gap-2">
                <p className="text-muted-foreground">{base.version === latest.version ? `Version ${latest.version}` : `Changes from version ${base.version} to ${latest.version}`}</p>
                {editable && base.version !== policy.active_version && <Button size="sm" variant="outline" disabled={busy} onClick={() => onRollback(base.version)}>Restore version {base.version}</Button>}
              </div>
              <pre className="bg-muted overflow-auto rounded-md border py-2 font-mono text-xs leading-5" aria-label="Policy comparison">
                {diffLines(base.source, latest.source).map((l, i) => <div key={i} className={cn("px-3", l.kind === "add" && "bg-allow/15 text-allow-ink", l.kind === "remove" && "bg-block/12 text-block-ink")}>{{ same: "  ", add: "+ ", remove: "- " }[l.kind]}{l.text}</div>)}
              </pre>
            </div>
          </div>
        );
      }}
    </Async>
  );
}

function Assignment({ policy, editable }: { policy: Policy; editable: boolean }) {
  const client = useQueryClient();
  const agents = useQuery({ queryKey: ["agents", "all"], queryFn: () => api<S["AgentOut"][]>("/agents") });
  const save = useMutation({ mutationFn: (body: object) => api(`/policies/${policy.id}`, { method: "PATCH", body }), onSuccess: () => client.invalidateQueries({ predicate: (q) => ["policy", "policies", "agent", "agents"].includes(String(q.queryKey[0])) }) });
  // Show the requested state while it is being saved, so a click never looks ignored.
  const wanted = save.isPending ? (save.variables as { applies_to_all?: boolean; agent_ids?: string[] }) : {};
  const everyone = wanted.applies_to_all ?? policy.applies_to_all;
  const assigned = new Set(wanted.agent_ids ?? policy.agent_ids);
  return (
    <fieldset disabled={!editable || save.isPending} className="space-y-2">
      <label className="flex items-center gap-2 font-medium"><input type="checkbox" className="accent-primary" checked={everyone} onChange={(e) => save.mutate({ applies_to_all: e.target.checked })} />Every agent, including future ones</label>
      <Async query={agents} rows={2}>
        {(items) => <div className="space-y-1">{items.map((a) => <label key={a.id} className={cn("flex items-center gap-2", everyone && "text-muted-foreground")}><input type="checkbox" className="accent-primary" disabled={everyone} checked={everyone || assigned.has(a.id)} onChange={(e) => save.mutate({ agent_ids: e.target.checked ? [...assigned, a.id] : [...assigned].filter((x) => x !== a.id) })} />{a.name}<span className="text-muted-foreground text-xs">{a.environment}</span></label>)}</div>}
      </Async>
      <FormError error={save.error} />
    </fieldset>
  );
}

function PolicyEditor({ policy }: { policy: Policy }) {
  const { can } = useSession();
  const editable = can("policies:write");
  const client = useQueryClient();
  const [source, setSource] = useState(policy.source);
  const [doc, setDoc] = useState<Doc>(policy.document as unknown as Doc);
  const [note, setNote] = useState("");
  const [view, setView] = useState("rules");
  const dirty = source !== policy.source;

  const check = useMutation({ mutationFn: (body: { source: string } | { document: Doc }) => api<Valid>("/policies/validate", { body }) });
  const { mutate: validate } = check;
  useEffect(() => {
    if (view !== "yaml") return;
    const t = setTimeout(() => validate({ source }, { onSuccess: (v) => setDoc(v.document) }), 350);
    return () => clearTimeout(t);
  }, [source, view, validate]);
  const editDoc = (next: Doc) => {
    setDoc(next);
    // The server renders the YAML, so both views always describe the same policy.
    validate({ document: next }, { onSuccess: (v) => setSource(v.source) });
  };

  const refresh = () => client.invalidateQueries({ predicate: (q) => ["policy", "policies"].includes(String(q.queryKey[0])) });
  const save = useMutation({ mutationFn: () => api(`/policies/${policy.id}`, { method: "PATCH", body: { source, note } }), onSuccess: () => { setNote(""); return refresh(); } });
  const act = useMutation({ mutationFn: ({ verb, version }: { verb: "activate" | "rollback"; version?: number }) => api(`/policies/${policy.id}/${verb}`, { body: { version: version ?? null } }), onSuccess: refresh });
  const deactivate = useMutation({ mutationFn: () => api(`/policies/${policy.id}`, { method: "PATCH", body: { status: "inactive" } }), onSuccess: refresh });
  const busy = save.isPending || act.isPending || deactivate.isPending;
  const behind = policy.active_version !== policy.latest_version;

  return (
    <>
      <PageHeader title={policy.name} description={policy.description}>
        <StateTag state={policy.status} />{policy.active_version && <Tag>Enforcing version {policy.active_version}</Tag>}
        {editable && (
          <>
            {policy.status === "active" && <Button size="sm" variant="ghost" disabled={busy} onClick={() => deactivate.mutate()}>Deactivate</Button>}
            {behind && <Button size="sm" variant={dirty ? "outline" : "default"} disabled={busy || dirty} title={dirty ? "Save your changes first" : undefined} onClick={() => act.mutate({ verb: "activate" })}>Activate version {policy.latest_version}</Button>}
          </>
        )}
      </PageHeader>
      <FormError error={act.error ?? deactivate.error} />
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <Panel>
          <Tabs value={view} onValueChange={setView}>
            <TabsList><TabsTrigger value="rules">Rules</TabsTrigger><TabsTrigger value="yaml">YAML</TabsTrigger><TabsTrigger value="versions">Versions</TabsTrigger></TabsList>
            <TabsContent value="rules" className="mt-4"><RuleBuilder doc={doc} onChange={editDoc} disabled={!editable} /></TabsContent>
            <TabsContent value="yaml" className="mt-4"><Textarea aria-label="Policy source" readOnly={!editable} spellCheck={false} rows={22} className="font-mono text-xs leading-5" value={source} onChange={(e) => setSource(e.target.value)} /></TabsContent>
            <TabsContent value="versions" className="mt-4"><Versions policy={policy} busy={busy} editable={editable} onRollback={(version) => act.mutate({ verb: "rollback", version })} /></TabsContent>
          </Tabs>
          {view !== "versions" && (
            <div className="mt-4 space-y-3">
              <FormError error={check.error} />
              {editable && (
                <div className="flex flex-wrap items-center gap-2 border-t pt-4">
                  <Input aria-label="Change note" className="h-8 min-w-48 flex-1" placeholder="What changed, for the version history" value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} />
                  <Button size="sm" disabled={!dirty || busy || check.isPending || !!check.error} onClick={() => save.mutate()}>Save as version {policy.latest_version + 1}</Button>
                </div>
              )}
              <FormError error={save.error} />
              {policy.status === "active" && behind && <p className="text-muted-foreground text-xs">Version {policy.active_version} stays in force until you activate the newer one.</p>}
            </div>
          )}
        </Panel>
        <div className="space-y-4">{can("policies:simulate") && <Simulator source={source} />}<Panel title="Applies to"><Assignment policy={policy} editable={editable} /></Panel></div>
      </div>
    </>
  );
}

export default function PolicyPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const q = useQuery({ queryKey: ["policy", id], queryFn: () => api<Policy>(`/policies/${id}`) });
  // Remount after a save so that the editor starts from the stored version.
  return <Async query={q} rows={8}>{(p) => <PolicyEditor key={p.latest_version} policy={p} />}</Async>;
}
