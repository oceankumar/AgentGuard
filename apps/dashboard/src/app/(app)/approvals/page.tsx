"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Async, DecisionTag, Empty, FormError, Json, LevelTag, PageHeader, Panel, Select, StateTag, TextLink, Time } from "@/components/common";
import { Findings } from "@/components/request-detail";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, query, type S } from "@/lib/api";
import { words } from "@/lib/format";
import { useSession } from "@/lib/session";

type Verb = "approve" | "reject" | "request-clarification" | "clarify";
interface Message { by: string; action: string; message: string; at: string }

function Card({ a }: { a: S["ApprovalOut"] }) {
  const { can } = useSession();
  const client = useQueryClient();
  const [note, setNote] = useState("");
  const act = useMutation({
    mutationFn: (verb: Verb) => api(`/approvals/${a.id}/${verb}`, { body: verb === "approve" || verb === "reject" ? { note } : { message: note } }),
    onSuccess: () => { setNote(""); return client.invalidateQueries({ queryKey: ["approvals"] }); },
  });
  const open = a.status === "pending" || a.status === "clarification_requested";
  const answering = a.status === "clarification_requested" && can("gateway:execute");
  return (
    <Panel flush>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b px-4 py-3">
        <code className="font-mono font-medium">{a.tool_name}</code>
        <span className="text-muted-foreground">requested by</span><TextLink href={`/agents/${a.agent_id}`}>{a.agent_name}</TextLink>
        <span className="text-muted-foreground">in {a.environment}</span>
        <span className="ml-auto flex items-center gap-2"><LevelTag level={a.risk_level} score={a.risk_score} /><StateTag state={a.status} /></span>
      </div>
      <div className="grid gap-5 p-4 lg:grid-cols-2">
        <div className="min-w-0 space-y-3">
          <div><p className="text-muted-foreground mb-1 text-xs">Why approval is needed</p><ul className="space-y-0.5">{a.reasons.map((r) => <li key={r}>{words(r)}</li>)}</ul></div>
          <div><p className="text-muted-foreground mb-1 text-xs">Arguments, redacted</p><Json value={a.arguments} /></div>
        </div>
        <div className="min-w-0 space-y-3">
          {a.findings.length > 0 && <Findings items={a.findings as unknown as S["Finding"][]} />}
          {a.matched_policies.length > 0 && <div><p className="text-muted-foreground mb-1 text-xs">Policies</p>{(a.matched_policies as unknown as S["PolicyMatch"][]).map((m) => <p key={m.policy_id + m.rule_id} className="flex flex-wrap items-center gap-2"><DecisionTag decision={m.action} />{m.policy_name}, version {m.version}</p>)}</div>}
          {a.thread.length > 0 && <div><p className="text-muted-foreground mb-1 text-xs">Discussion</p><ul className="space-y-1">{(a.thread as unknown as Message[]).map((m, i) => <li key={i}><span className="font-medium">{words(m.action)}</span>{m.message && `: ${m.message}`} <span className="text-muted-foreground"><Time iso={m.at} /></span></li>)}</ul></div>}
          <p className="text-muted-foreground text-xs">Requested <Time iso={a.created_at} />. {open ? "Expires" : "Expiry"} <Time iso={a.expires_at} />. <TextLink href={`/requests/${a.request_id}`}>Open full request</TextLink></p>
        </div>
      </div>
      {open && (can("approvals:decide") || answering) && (
        <div className="space-y-2 border-t px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input aria-label="Note" className="h-8 min-w-40 flex-1" placeholder={answering ? "Answer the reviewer" : "Note for the record, or a question for the agent's owner"} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />
            {answering && <Button size="sm" variant="outline" disabled={!note || act.isPending} onClick={() => act.mutate("clarify")}>Send answer</Button>}
            {can("approvals:decide") && (
              <>
                {a.status === "pending" && <Button size="sm" variant="ghost" disabled={!note || act.isPending} onClick={() => act.mutate("request-clarification")}>Ask</Button>}
                <Button size="sm" variant="outline" disabled={act.isPending} onClick={() => act.mutate("reject")}>Reject</Button>
                <Button size="sm" disabled={act.isPending} onClick={() => act.mutate("approve")}>Approve once</Button>
              </>
            )}
          </div>
          <FormError error={act.error} />
        </div>
      )}
    </Panel>
  );
}

export default function ApprovalsPage() {
  const [status, setStatus] = useState("pending");
  const q = useQuery({ queryKey: ["approvals", "list", status], queryFn: () => api<S["Page_ApprovalOut_"]>(`/approvals${query({ status, limit: 50 })}`), refetchInterval: 5_000 });
  return (
    <>
      <PageHeader title="Approvals" description="An approval covers exactly one run of exactly this request. If the arguments, tool or policies change, it no longer applies.">
        <Select label="Status" value={status} onChange={setStatus} options={["pending", "clarification_requested", "approved", "consumed", "rejected", "expired", { value: "all", label: "All" }]} />
      </PageHeader>
      <Async query={q} isEmpty={(d) => !d.items.length} empty={<Panel><Empty title={status === "pending" ? "Nothing is waiting for you" : "No approvals with this status"}>Requests land here when a policy, a tool setting or the risk score calls for a reviewer.</Empty></Panel>}>
        {(d) => <div className="space-y-4">{d.items.map((a) => <Card key={a.id} a={a} />)}</div>}
      </Async>
    </>
  );
}
