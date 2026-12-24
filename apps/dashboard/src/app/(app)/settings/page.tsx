"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Async, Cell, Field, FormError, PageHeader, Panel, Row, Select, Table, Time } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, type S } from "@/lib/api";
import { words } from "@/lib/format";
import { useSession } from "@/lib/session";

const ROLES = ["owner", "administrator", "developer", "security_reviewer", "viewer"];
/** Mirrors DEFAULT_HANDLING in the gateway's security package. */
const TYPES: Record<string, string> = { private_key: "block", api_key: "block", access_token: "block", password: "block", payment_card: "mask", iban: "mask", government_id: "mask", confidential_marker: "require_approval", email: "allow", phone: "allow", custom: "mask" };

function Detection({ workspace }: { workspace: S["WorkspaceOut"] }) {
  const { can } = useSession();
  const client = useQueryClient();
  const [s, setS] = useState(workspace.settings);
  const inj = s.injection!, sen = s.sensitive!;
  const setInj = (p: Partial<typeof inj>) => setS({ ...s, injection: { ...inj, ...p } });
  const setSen = (p: Partial<typeof sen>) => setS({ ...s, sensitive: { ...sen, ...p } });
  const save = useMutation({ mutationFn: () => api(`/workspaces/${workspace.id}`, { method: "PATCH", body: { settings: s } }), onSuccess: () => client.invalidateQueries({ queryKey: ["workspace"] }) });
  const check = (label: string, value: boolean | undefined, set: (v: boolean) => void, hint?: string) => <label className="flex items-start gap-2"><input type="checkbox" className="accent-primary mt-1" checked={!!value} onChange={(e) => set(e.target.checked)} /><span>{label}{hint && <span className="text-muted-foreground block text-xs">{hint}</span>}</span></label>;
  return (
    <fieldset disabled={!can("settings:write")} className="space-y-4">
      <Panel title="Prompt injection">
        <div className="space-y-4">
          {check("Inspect arguments, untrusted content and tool output", inj.enabled, (enabled) => setInj({ enabled }))}
          <div className="grid gap-4 sm:grid-cols-3">
            <Field label="When something is found"><Select label="When something is found" className="h-9 w-full" value={inj.mode ?? "require_approval"} onChange={(v) => setInj({ mode: v as "block" })} options={[{ value: "require_approval", label: "Ask a reviewer" }, { value: "block", label: "Block" }, { value: "monitor", label: "Only record it" }]} /></Field>
            <Field label="Report at confidence" hint="0.50 is the calibrated operating point"><Input type="number" min={0.05} max={1} step={0.05} value={inj.threshold} onChange={(e) => setInj({ threshold: Number(e.target.value) })} /></Field>
            <Field label="Always block at confidence"><Input type="number" min={0.05} max={1} step={0.05} value={inj.block_threshold} onChange={(e) => setInj({ block_threshold: Number(e.target.value) })} /></Field>
          </div>
          {check("Use the semantic classifier", inj.semantic_enabled, (v) => setInj({ semantic_enabled: v }), "Runs locally. Without it, only known patterns are caught.")}
          {check("Let an LLM judge ambiguous content", inj.llm_enabled, (v) => setInj({ llm_enabled: v, llm_allow_external: v }), "Sends redacted text to the endpoint your operator configured. Has no effect if none is configured.")}
        </div>
      </Panel>
      <Panel title="Sensitive data" aside="In tool output, everything except allowed types is masked">
        <div className="grid gap-x-6 gap-y-3 sm:grid-cols-2 xl:grid-cols-3">
          {Object.entries(TYPES).map(([t, d]) => (
            <label key={t} className="flex items-center justify-between gap-3">{words(t)}
              <Select label={`Handling of ${words(t)}`} value={sen.handling?.[t] ?? d} onChange={(v) => setSen({ handling: { ...sen.handling, [t]: v as "mask" } })} options={[{ value: "allow", label: "Allow and record" }, { value: "mask", label: "Mask" }, { value: "tokenize", label: "Reversible token" }, { value: "require_approval", label: "Ask a reviewer" }, { value: "block", label: "Block" }]} />
            </label>
          ))}
        </div>
        <div className="mt-4 border-t pt-4">{check("Allow reversible tokens", sen.allow_reversible_tokens, (v) => setSen({ allow_reversible_tokens: v }), "Keeps encrypted originals for a day. Reviewers can reveal them, and every reveal is audited. Otherwise tokens fall back to masking.")}</div>
      </Panel>
      <Panel title="Governance">
        <div className="space-y-4">
          {check("Require someone else to approve", s.require_separate_approver, (v) => setS({ ...s, require_separate_approver: v }), "People cannot approve requests they sent themselves.")}
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Keep requests for, in days"><Input type="number" min={1} max={3650} value={s.request_retention_days} onChange={(e) => setS({ ...s, request_retention_days: Number(e.target.value) })} /></Field>
            <Field label="Keep audit events for, in days" hint="At least 30"><Input type="number" min={30} max={3650} value={s.audit_retention_days} onChange={(e) => setS({ ...s, audit_retention_days: Number(e.target.value) })} /></Field>
          </div>
        </div>
      </Panel>
      <FormError error={save.error} />
      {can("settings:write") ? <Button size="sm" disabled={save.isPending} onClick={() => save.mutate()}>{save.isPending ? "Saving" : "Save settings"}</Button> : <p className="text-muted-foreground text-xs">Only owners and administrators can change these.</p>}
      {save.isSuccess && <span role="status" className="text-muted-foreground ml-3 text-xs">Saved. Applies to the next request.</span>}
    </fieldset>
  );
}

function Members({ id }: { id: string }) {
  const { can, me } = useSession();
  const client = useQueryClient();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("developer");
  const q = useQuery({ queryKey: ["members"], queryFn: () => api<S["MemberOut"][]>(`/workspaces/${id}/members`) });
  const refresh = () => client.invalidateQueries({ queryKey: ["members"] });
  const add = useMutation({ mutationFn: () => api(`/workspaces/${id}/members`, { body: { email, role } }), onSuccess: () => { setEmail(""); return refresh(); } });
  const change = useMutation({ mutationFn: ({ user, role: r }: { user: string; role: string | null }) => api(`/workspaces/${id}/members/${user}`, r ? { method: "PATCH", body: { role: r } } : { method: "DELETE" }), onSuccess: refresh });
  const manage = can("members:write");
  return (
    <Panel title="Members" flush>
      <Async query={q} rows={2}>
        {(items) => <Table label="Members" head={["Name", "Email", "Role", "Joined", ""]}>{items.map((m) => <Row key={m.user_id}><Cell>{m.name}{m.user_id === me.id && <span className="text-muted-foreground"> (you)</span>}</Cell><Cell>{m.email}</Cell><Cell>{manage ? <Select label={`Role of ${m.name}`} value={m.role} onChange={(r) => change.mutate({ user: m.user_id, role: r })} options={ROLES} /> : words(m.role)}</Cell><Cell><Time iso={m.created_at} /></Cell><Cell right>{manage && m.user_id !== me.id && <Button size="sm" variant="ghost" onClick={() => change.mutate({ user: m.user_id, role: null })}>Remove</Button>}</Cell></Row>)}</Table>}
      </Async>
      {manage && (
        <form className="space-y-2 border-t p-4" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
          <div className="flex flex-wrap gap-2"><Input aria-label="Email of the person to add" required type="email" className="h-8 w-64" placeholder="Email of an existing account" value={email} onChange={(e) => setEmail(e.target.value)} /><Select label="Role" value={role} onChange={setRole} options={ROLES} /><Button size="sm" variant="outline" type="submit" disabled={add.isPending}>Add member</Button></div>
          <FormError error={add.error ?? change.error} />
        </form>
      )}
    </Panel>
  );
}

function CreateWorkspace() {
  const client = useQueryClient();
  const { switchTo } = useSession();
  const [name, setName] = useState("");
  const create = useMutation({ mutationFn: () => api<S["WorkspaceOut"]>("/workspaces", { body: { name } }), onSuccess: async (w) => { await client.refetchQueries({ queryKey: ["me"] }); switchTo(w.id); } });
  return <Panel title="Create another workspace"><form className="space-y-2" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}><div className="flex gap-2"><Input aria-label="Workspace name" required className="h-8 w-64" value={name} onChange={(e) => setName(e.target.value)} placeholder="Name" /><Button size="sm" variant="outline" type="submit" disabled={create.isPending}>Create</Button></div><FormError error={create.error} /></form></Panel>;
}

export default function SettingsPage() {
  const { workspace } = useSession();
  const q = useQuery({ queryKey: ["workspace", workspace.workspace_id], queryFn: () => api<S["WorkspaceOut"]>(`/workspaces/${workspace.workspace_id}`) });
  return (
    <>
      <PageHeader title="Settings" description={`Applies to ${workspace.name}.`} />
      <div className="max-w-5xl space-y-4"><Async query={q} rows={8}>{(w) => <Detection key={w.id} workspace={w} />}</Async><Members id={workspace.workspace_id} /><CreateWorkspace /></div>
    </>
  );
}
