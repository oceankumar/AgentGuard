"use client";

import { Trash2 } from "lucide-react";
import { Field, Select } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export interface Param { path: string; op: string; value?: unknown }
export interface Rule { id?: string | null; tool: string; action: string; reason?: string | null; category?: string | null; when?: Record<string, unknown> & { parameters?: Param[]; risk_score_gte?: number | null } }
export interface Doc { name: string; description?: string | null; environment?: string | string[] | null; default_action?: string | null; rules: Rule[] }

const ACTIONS = [{ value: "allow", label: "Allow" }, { value: "redact", label: "Redact" }, { value: "require_approval", label: "Require approval" }, { value: "block", label: "Block" }];
const OPS = ["eq", "ne", "gt", "gte", "lt", "lte", "contains", "matches", "exists", "not_exists"].map((v) => ({ value: v, label: { eq: "equals", ne: "is not", gt: "is above", gte: "is at least", lt: "is below", lte: "is at most", contains: "contains", matches: "matches regex", exists: "is present", not_exists: "is missing" }[v] ?? v }));
const parse = (s: string): unknown => { try { return JSON.parse(s) as unknown; } catch { return s; } };
const show = (v: unknown) => (typeof v === "string" ? v : v === undefined || v === null ? "" : JSON.stringify(v));

/** Edits the common parts of a policy. Conditions it has no control for are kept and listed. */
export function RuleBuilder({ doc, onChange, disabled }: { doc: Doc; onChange: (d: Doc) => void; disabled?: boolean }) {
  const setRule = (i: number, patch: Partial<Rule>) => onChange({ ...doc, rules: doc.rules.map((r, n) => (n === i ? { ...r, ...patch } : r)) });
  const setWhen = (i: number, patch: NonNullable<Rule["when"]>) => setRule(i, { when: { ...doc.rules[i]?.when, ...patch } });
  const env = Array.isArray(doc.environment) ? doc.environment.join(",") : (doc.environment ?? "any");
  return (
    <fieldset disabled={disabled} className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-3">
        <Field label="Name"><Input value={doc.name} onChange={(e) => onChange({ ...doc, name: e.target.value })} /></Field>
        <Field label="Applies in"><Select label="Applies in" className="h-9 w-full" value={env} onChange={(v) => onChange({ ...doc, environment: v === "any" ? null : v.includes(",") ? v.split(",") : v })} options={[{ value: "any", label: "Every environment" }, "development", "staging", "production", ...(env.includes(",") ? [{ value: env, label: env.replaceAll(",", ", ") }] : [])]} /></Field>
        <Field label="When no rule matches"><Select label="When no rule matches" className="h-9 w-full" value={doc.default_action ?? "none"} onChange={(v) => onChange({ ...doc, default_action: v === "none" ? null : v })} options={[{ value: "none", label: "No opinion" }, ...ACTIONS]} /></Field>
      </div>
      <ol className="space-y-2">
        {doc.rules.map((rule, i) => {
          const params = rule.when?.parameters ?? [];
          const other = Object.entries(rule.when ?? {}).filter(([k, v]) => !["parameters", "risk_score_gte"].includes(k) && v !== null && v !== undefined).map(([k]) => k.replaceAll("_", " "));
          const setParam = (n: number, patch: Partial<Param>) => setWhen(i, { parameters: params.map((p, m) => (m === n ? { ...p, ...patch } : p)) });
          return (
            <li key={i} className="rounded-md border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <Select label={`Action of rule ${i + 1}`} value={rule.action} onChange={(action) => setRule(i, { action })} options={ACTIONS} />
                <span className="text-muted-foreground">calls to</span>
                <Input aria-label={`Tool pattern of rule ${i + 1}`} className="h-8 w-48 font-mono text-xs" value={rule.tool} onChange={(e) => setRule(i, { tool: e.target.value })} placeholder="database.*" />
                <span className="flex-1" />
                <Button type="button" variant="ghost" size="sm" onClick={() => setWhen(i, { parameters: [...params, { path: "", op: "eq", value: "" }] })}>Add condition</Button>
                <Button type="button" variant="ghost" size="icon" className="size-7" aria-label={`Remove rule ${i + 1}`} onClick={() => onChange({ ...doc, rules: doc.rules.filter((_, n) => n !== i) })}><Trash2 /></Button>
              </div>
              {params.map((p, n) => (
                <div key={n} className="mt-2 flex flex-wrap items-center gap-2 pl-3">
                  <span className="text-muted-foreground w-9">{n ? "and" : "when"}</span>
                  <Input aria-label="Argument" className="h-8 w-36 font-mono text-xs" value={p.path} onChange={(e) => setParam(n, { path: e.target.value })} placeholder="limit" />
                  <Select label="Comparison" value={p.op} onChange={(op) => setParam(n, { op })} options={OPS.some((o) => o.value === p.op) ? OPS : [...OPS, p.op]} />
                  {!p.op.endsWith("exists") && <Input aria-label="Value" className="h-8 w-40 font-mono text-xs" value={show(p.value)} onChange={(e) => setParam(n, { value: parse(e.target.value) })} />}
                  <Button type="button" variant="ghost" size="icon" className="size-7" aria-label="Remove condition" onClick={() => setWhen(i, { parameters: params.filter((_, m) => m !== n) })}><Trash2 /></Button>
                </div>
              ))}
              <div className="mt-2 flex flex-wrap items-center gap-2 pl-3">
                <span className="text-muted-foreground">Risk score at least</span>
                <Input aria-label="Minimum risk score" type="number" min={0} max={1} step={0.05} className="h-8 w-20" placeholder="any" value={rule.when?.risk_score_gte ?? ""} onChange={(e) => setWhen(i, { risk_score_gte: e.target.value === "" ? null : Number(e.target.value) })} />
                <Input aria-label="Reason shown to the agent" className="h-8 min-w-48 flex-1" placeholder="Reason shown to the agent and reviewers" value={rule.reason ?? ""} onChange={(e) => setRule(i, { reason: e.target.value || null })} />
              </div>
              {other.length > 0 && <p className="text-muted-foreground mt-2 pl-3 text-xs">Also depends on {other.join(", ")}. Edit that in the YAML view.</p>}
            </li>
          );
        })}
      </ol>
      <Button type="button" variant="outline" size="sm" onClick={() => onChange({ ...doc, rules: [...doc.rules, { tool: "*", action: "require_approval" }] })}>Add rule</Button>
      <p className="text-muted-foreground text-xs">Order does not matter: when several rules match, the strictest action wins.</p>
    </fieldset>
  );
}
