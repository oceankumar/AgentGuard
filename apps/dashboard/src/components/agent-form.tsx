"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { Field, FormError, Tag } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { api, type S } from "@/lib/api";
import { useSession } from "@/lib/session";

const optionalInt = z.union([z.literal(""), z.coerce.number().int().min(1)]);
const schema = z.object({
  name: z.string().min(1, "Name the agent").max(120),
  description: z.string().max(1000),
  framework: z.string().min(1, "Enter a framework, or 'custom'").max(64),
  environment: z.enum(["development", "staging", "production"]),
  risk_threshold: z.coerce.number().min(0).max(1),
  rate_limit_per_minute: z.coerce.number().int().min(1),
  daily_request_limit: optionalInt,
  daily_token_budget: optionalInt,
});
const FIELD = "select border-input bg-card h-9 w-full rounded-md border pr-8 pl-3";

function Choices({ title, items, value, onChange, disabled }: { title: string; items: { id: string; label: string; tag?: string }[]; value: Set<string>; onChange: (v: Set<string>) => void; disabled?: boolean }) {
  return (
    <fieldset disabled={disabled}>
      <legend className="mb-1.5 font-medium">{title}</legend>
      <div className="max-h-40 space-y-0.5 overflow-y-auto rounded-md border p-2">
        {items.length === 0 && <p className="text-muted-foreground p-1">None registered yet.</p>}
        {items.map((i) => (
          <label key={i.id} className="hover:bg-accent flex items-center gap-2 rounded px-1.5 py-1">
            <input type="checkbox" className="accent-primary" checked={value.has(i.id)} onChange={(e) => { const next = new Set(value); if (e.target.checked) next.add(i.id); else next.delete(i.id); onChange(next); }} />
            <span className="min-w-0 flex-1 truncate">{i.label}</span>{i.tag && <Tag>{i.tag}</Tag>}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

export function AgentDialog({ agent, children }: { agent?: S["AgentOut"]; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{children}</DialogTrigger>
      <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-2xl" aria-describedby={undefined}>
        <DialogHeader><DialogTitle>{agent ? "Edit agent" : "Register agent"}</DialogTitle></DialogHeader>
        <Form agent={agent} done={() => setOpen(false)} />
      </DialogContent>
    </Dialog>
  );
}

function Form({ agent, done }: { agent?: S["AgentOut"]; done: () => void }) {
  const client = useQueryClient();
  const { can } = useSession();
  const tools = useQuery({ queryKey: ["tools"], queryFn: () => api<S["ToolOut"][]>("/tools") });
  const policies = useQuery({ queryKey: ["policies"], queryFn: () => api<S["PolicyOut"][]>("/policies") });
  const [toolIds, setToolIds] = useState(new Set(agent?.tools?.map((t) => t.tool_id)));
  const [policyIds, setPolicyIds] = useState(new Set(agent?.policy_ids));
  const form = useForm({
    resolver: zodResolver(schema),
    defaultValues: {
      name: agent?.name ?? "", description: agent?.description ?? "", framework: agent?.framework ?? "custom", environment: (agent?.environment ?? "development") as "development",
      risk_threshold: agent?.risk_threshold ?? 0.7, rate_limit_per_minute: agent?.rate_limit_per_minute ?? 60, daily_request_limit: agent?.daily_request_limit ?? "", daily_token_budget: agent?.daily_token_budget ?? "",
    },
  });
  const save = useMutation({
    mutationFn: (v: z.output<typeof schema>) => {
      const granted = new Map(agent?.tools?.map((t) => [t.tool_id, t.permissions]));
      const body = {
        ...v, daily_request_limit: v.daily_request_limit || null, daily_token_budget: v.daily_token_budget || null,
        // Grant what each tool asks for. Existing grants are kept as they are.
        tools: [...toolIds].map((id) => ({ tool_id: id, permissions: granted.get(id) ?? tools.data?.find((t) => t.id === id)?.required_permissions ?? [] })),
        ...(can("policies:write") ? { policy_ids: [...policyIds] } : {}),
      };
      return agent ? api(`/agents/${agent.id}`, { method: "PATCH", body }) : api("/agents", { body });
    },
    onSuccess: async () => { await client.invalidateQueries({ predicate: (q) => ["agents", "agent"].includes(String(q.queryKey[0])) }); done(); },
  });
  const e = form.formState.errors;
  return (
    <form className="space-y-4" noValidate onSubmit={form.handleSubmit((v) => save.mutate(v))}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Name" error={e.name?.message}><Input {...form.register("name")} /></Field>
        <Field label="Framework" error={e.framework?.message}><Input {...form.register("framework")} /></Field>
        <Field label="Environment"><select className={FIELD} {...form.register("environment")}><option value="development">Development</option><option value="staging">Staging</option><option value="production">Production</option></select></Field>
        <Field label="Risk threshold" hint="At or above this score, a reviewer decides" error={e.risk_threshold?.message}><Input type="number" step="0.05" min="0" max="1" {...form.register("risk_threshold")} /></Field>
        <Field label="Requests per minute" error={e.rate_limit_per_minute?.message}><Input type="number" min="1" {...form.register("rate_limit_per_minute")} /></Field>
        <Field label="Requests per day" hint="Leave empty for no limit" error={e.daily_request_limit?.message}><Input type="number" min="1" {...form.register("daily_request_limit")} /></Field>
        <Field label="LLM tokens per day" hint="Counts what the agent reports" error={e.daily_token_budget?.message}><Input type="number" min="1" {...form.register("daily_token_budget")} /></Field>
      </div>
      <Field label="Description" error={e.description?.message}><Textarea rows={2} {...form.register("description")} /></Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Choices title="Allowed tools" value={toolIds} onChange={setToolIds} items={(tools.data ?? []).map((t) => ({ id: t.id, label: t.name, tag: t.risk }))} />
        <Choices title="Policies" value={policyIds} onChange={setPolicyIds} disabled={!can("policies:write")} items={(policies.data ?? []).map((p) => ({ id: p.id, label: p.name, tag: p.applies_to_all ? "all agents" : p.status }))} />
      </div>
      <FormError error={save.error} />
      <DialogFooter><Button type="submit" disabled={save.isPending || tools.isPending}>{save.isPending ? "Saving" : agent ? "Save changes" : "Register agent"}</Button></DialogFooter>
    </form>
  );
}
