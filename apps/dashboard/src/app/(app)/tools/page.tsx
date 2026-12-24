"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Async, Cell, Empty, Field, FormError, LevelTag, PageHeader, Panel, Row, Select, Table, Tag } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { api, type S } from "@/lib/api";
import { ms, words } from "@/lib/format";
import { useSession } from "@/lib/session";

type Tool = S["ToolOut"];
const ENVS = ["development", "staging", "production"] as const;
const list = (s: string) => s.split(/[\s,]+/).filter(Boolean);

function Editor({ tool, done }: { tool: Tool | null; done: () => void }) {
  const client = useQueryClient();
  const handlers = useQuery({ queryKey: ["handlers"], queryFn: () => api<S["HandlerOut"][]>("/tools/handlers"), staleTime: Infinity });
  const [f, setF] = useState({
    name: tool?.name ?? "", description: tool?.description ?? "", category: tool?.category ?? "custom", risk: tool?.risk ?? "medium", handler: tool?.handler ?? "external",
    schema: JSON.stringify(tool?.input_schema ?? { type: "object", properties: { query: { type: "string" } }, required: ["query"] }, null, 2),
    hosts: tool?.allowed_hosts?.join(", ") ?? "", permissions: tool?.required_permissions?.join(", ") ?? "", timeout: tool?.timeout_ms ?? 5000, output: tool?.max_output_bytes ?? 65536,
    approval: tool?.requires_approval ?? false, inspect: tool?.inspect_output ?? true, enabled: tool?.enabled ?? true, environments: new Set<string>(tool?.environments ?? ENVS),
  });
  const set = <K extends keyof typeof f>(k: K) => (v: (typeof f)[K]) => setF((p) => ({ ...p, [k]: v }));
  const save = useMutation({
    mutationFn: async () => {
      let input_schema: unknown;
      try { input_schema = JSON.parse(f.schema); } catch { throw new Error("The input schema is not valid JSON"); }
      const body = {
        description: f.description, category: f.category, risk: f.risk, handler: f.handler, input_schema, allowed_hosts: list(f.hosts), required_permissions: list(f.permissions),
        timeout_ms: Number(f.timeout), max_output_bytes: Number(f.output), requires_approval: f.approval, inspect_output: f.inspect, enabled: f.enabled, environments: [...f.environments],
      };
      return tool ? api(`/tools/${tool.id}`, { method: "PATCH", body }) : api("/tools", { body: { name: f.name, ...body } });
    },
    onSuccess: async () => { await client.invalidateQueries({ queryKey: ["tools"] }); done(); },
  });
  const check = (label: string, k: "approval" | "inspect" | "enabled") => <label className="flex items-center gap-2"><input type="checkbox" className="accent-primary" checked={f[k]} onChange={(e) => set(k)(e.target.checked)} />{label}</label>;
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Name" hint="Agents call the tool by this name"><Input required disabled={!!tool} value={f.name} onChange={(e) => set("name")(e.target.value)} placeholder="crm.lookup" className="font-mono" /></Field>
        <Field label="Handler" hint={handlers.data?.find((h) => h.key === f.handler)?.description}><Select label="Handler" className="h-9 w-full" value={f.handler} onChange={set("handler")} options={(handlers.data ?? []).map((h) => ({ value: h.key, label: h.key }))} /></Field>
        <Field label="Category"><Select label="Category" className="h-9 w-full" value={f.category} onChange={(v) => set("category")(v as Tool["category"])} options={["read_only", "database", "file", "http", "email", "code_execution", "administrative", "custom"]} /></Field>
        <Field label="Risk"><Select label="Risk" className="h-9 w-full" value={f.risk} onChange={(v) => set("risk")(v as "low")} options={["low", "medium", "high", "critical"]} /></Field>
      </div>
      <Field label="Description"><Input value={f.description} onChange={(e) => set("description")(e.target.value)} maxLength={1000} /></Field>
      <Field label="Input schema" hint="JSON Schema. Arguments that are not declared here are refused."><Textarea rows={9} spellCheck={false} className="font-mono text-xs" value={f.schema} onChange={(e) => set("schema")(e.target.value)} /></Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Allowed hosts" hint="Required for http.get, e.g. api.example.com, *.cdn.example.com"><Input value={f.hosts} onChange={(e) => set("hosts")(e.target.value)} /></Field>
        <Field label="Required permissions" hint="Comma-separated; each agent grant must include them"><Input value={f.permissions} onChange={(e) => set("permissions")(e.target.value)} /></Field>
        <Field label="Timeout in ms"><Input type="number" min={50} max={60000} value={f.timeout} onChange={(e) => set("timeout")(Number(e.target.value))} /></Field>
        <Field label="Largest output in bytes"><Input type="number" min={256} max={262144} value={f.output} onChange={(e) => set("output")(Number(e.target.value))} /></Field>
      </div>
      <fieldset><legend className="mb-1.5 font-medium">Available in</legend><div className="flex gap-4">{ENVS.map((env) => <label key={env} className="flex items-center gap-2"><input type="checkbox" className="accent-primary" checked={f.environments.has(env)} onChange={(e) => { const n = new Set(f.environments); if (e.target.checked) n.add(env); else n.delete(env); set("environments")(n); }} />{words(env)}</label>)}</div></fieldset>
      <div className="flex flex-wrap gap-x-5 gap-y-2">{check("Always require approval", "approval")}{check("Inspect output", "inspect")}{check("Enabled", "enabled")}</div>
      <FormError error={save.error} />
      <DialogFooter><Button type="submit" disabled={save.isPending}>{save.isPending ? "Saving" : tool ? "Save changes" : "Register tool"}</Button></DialogFooter>
    </form>
  );
}

export default function ToolsPage() {
  const { can } = useSession();
  const [editing, setEditing] = useState<Tool | "new" | null>(null);
  const q = useQuery({ queryKey: ["tools"], queryFn: () => api<Tool[]>("/tools") });
  const add = can("tools:write") && <Button size="sm" onClick={() => setEditing("new")}>Register tool</Button>;
  return (
    <>
      <PageHeader title="Tool Registry" description="A tool picks one of the gateway's built-in handlers, or runs in your process as external. Registering one never adds new code to the gateway.">{add}</PageHeader>
      <Panel flush>
        <Async query={q} isEmpty={(d) => !d.length} empty={<Empty title="No tools yet" action={add}>Agents can only call registered tools.</Empty>}>
          {(items) => (
            <Table label="Tools" head={["Tool", "Category", "Risk", "Handler", "Environments", { label: "Timeout", right: true }, "Controls"]}>
              {items.map((t) => (
                <Row key={t.id} onClick={can("tools:write") ? () => setEditing(t) : undefined}>
                  <Cell><button type="button" className="text-left hover:underline" onClick={() => can("tools:write") && setEditing(t)}><code className="font-mono text-xs font-medium">{t.name}</code></button><p className="text-muted-foreground max-w-sm truncate text-xs">{t.description}</p></Cell>
                  <Cell>{words(t.category)}</Cell>
                  <Cell><LevelTag level={t.risk ?? "medium"} /></Cell>
                  <Cell mono className="text-muted-foreground">{t.handler}</Cell>
                  <Cell className="text-muted-foreground">{t.environments?.length === 3 ? "All" : t.environments?.map(words).join(", ")}</Cell>
                  <Cell right>{ms(t.timeout_ms)}</Cell>
                  <Cell><span className="flex gap-1">{!t.enabled && <Tag tone="block">Disabled</Tag>}{t.requires_approval && <Tag tone="approval">Approval</Tag>}{!t.inspect_output && <Tag tone="serious">Output unchecked</Tag>}</span></Cell>
                </Row>
              ))}
            </Table>
          )}
        </Async>
      </Panel>
      <Dialog open={editing !== null} onOpenChange={(o) => !o && setEditing(null)}>
        <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-2xl" aria-describedby={undefined}>
          <DialogHeader><DialogTitle>{editing === "new" ? "Register tool" : "Edit tool"}</DialogTitle></DialogHeader>
          {editing && <Editor key={editing === "new" ? "new" : editing.id} tool={editing === "new" ? null : editing} done={() => setEditing(null)} />}
        </DialogContent>
      </Dialog>
    </>
  );
}
