"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { use, useState } from "react";
import { Async, Cell, DecisionTag, Facts, Field, FormError, LevelTag, PageHeader, Panel, Row, Select, StateTag, Table, TextLink, Time } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { api, type S } from "@/lib/api";
import { words } from "@/lib/format";
import { useSession } from "@/lib/session";

function Review({ incident }: { incident: S["IncidentDetail"] }) {
  const { can, workspace } = useSession();
  const client = useQueryClient();
  const [status, setStatus] = useState(incident.status);
  const [assignee, setAssignee] = useState(incident.assigned_to ?? "none");
  const [notes, setNotes] = useState(incident.resolution_notes);
  const members = useQuery({ queryKey: ["members"], queryFn: () => api<S["MemberOut"][]>(`/workspaces/${workspace.workspace_id}/members`) });
  const save = useMutation({
    mutationFn: () => api(`/incidents/${incident.id}`, { method: "PATCH", body: { status, assigned_to: assignee === "none" ? null : assignee, resolution_notes: notes } }),
    onSuccess: () => client.invalidateQueries({ predicate: (q) => ["incident", "incidents", "analytics"].includes(String(q.queryKey[0])) }),
  });
  const editable = can("incidents:write");
  return (
    <fieldset disabled={!editable} className="space-y-4">
      <Field label="Status"><Select label="Status" className="w-full" value={status} onChange={setStatus} options={["open", "investigating", "resolved", "false_positive"]} /></Field>
      <Field label="Assigned reviewer"><Select label="Assigned reviewer" className="w-full" value={assignee} onChange={setAssignee} options={[{ value: "none", label: "Nobody" }, ...(members.data ?? []).map((m) => ({ value: m.user_id, label: m.name }))]} /></Field>
      <Field label="Resolution notes"><Textarea rows={5} value={notes} onChange={(e) => setNotes(e.target.value)} maxLength={4000} /></Field>
      <FormError error={save.error} />
      {editable ? <Button size="sm" disabled={save.isPending} onClick={() => save.mutate()}>{save.isPending ? "Saving" : "Save review"}</Button> : <p className="text-muted-foreground text-xs">Your role can view incidents but not change them.</p>}
      {save.isSuccess && <span role="status" className="text-muted-foreground ml-3 text-xs">Saved</span>}
    </fieldset>
  );
}

export default function IncidentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const q = useQuery({ queryKey: ["incident", id], queryFn: () => api<S["IncidentDetail"]>(`/incidents/${id}`) });
  return (
    <Async query={q} rows={8}>
      {(i) => (
        <>
          <PageHeader title={i.title}><LevelTag level={i.severity} /><StateTag state={i.status} /></PageHeader>
          <div className="grid items-start gap-4 xl:grid-cols-[2fr_1fr]">
            <Panel title="Related requests" aside={i.event_count > i.requests.length ? `Latest ${i.requests.length} of ${i.event_count}` : `${i.event_count} in total`} flush>
              <Table label="Related requests" head={["When", "Tool", "Decision", "Risk", "Reason"]}>
                {i.requests.map((r) => (
                  <Row key={r.id}>
                    <Cell><Time iso={r.created_at} absolute /></Cell>
                    <Cell mono><TextLink href={`/requests/${r.id}`}>{r.tool_name}</TextLink></Cell>
                    <Cell><DecisionTag decision={r.decision} /></Cell>
                    <Cell><LevelTag level={r.risk_level} score={r.risk_score} /></Cell>
                    <Cell className="text-muted-foreground max-w-sm truncate">{r.reason}</Cell>
                  </Row>
                ))}
              </Table>
            </Panel>
            <div className="space-y-4">
              <Panel title="Review"><Review incident={i} key={i.id} /></Panel>
              <Panel title="Details"><Facts items={[["Category", words(i.category)], ["Agent", i.agent_id ? <TextLink key="a" href={`/agents/${i.agent_id}`}>Open agent</TextLink> : "Deleted"], ["Tool", i.tool_name], ["First seen", <Time key="f" iso={i.first_seen_at} absolute />], ["Last seen", <Time key="l" iso={i.last_seen_at} absolute />]]} /></Panel>
            </div>
          </div>
        </>
      )}
    </Async>
  );
}
