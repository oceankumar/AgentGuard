"use client";

import { useMutation } from "@tanstack/react-query";
import { ShieldCheck, ShieldX } from "lucide-react";
import { useState } from "react";
import { Async, Cell, DecisionTag, Empty, FormError, Json, PageHeader, Panel, Row, Select, Table, TextLink, Time } from "@/components/common";
import { More } from "@/components/more";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api, download, query, type S } from "@/lib/api";
import { number } from "@/lib/format";
import { usePages } from "@/lib/pages";

interface Verification { valid: boolean; problem: string | null; events: number; head_seq: number; head_hash: string; pruned_through: number }
const ACTIONS = [{ value: "all", label: "All actions" }, { value: "gateway.", label: "Gateway" }, { value: "approval.", label: "Approvals" }, { value: "policy.", label: "Policies" }, { value: "agent.", label: "Agents" }, { value: "tool.", label: "Tools" }, { value: "api_key.", label: "API keys" }, { value: "auth.", label: "Sign-ins" }, { value: "incident.", label: "Incidents" }, { value: "member.", label: "Members" }];

export default function AuditPage() {
  const [action, setAction] = useState("all");
  const [decision, setDecision] = useState("all");
  const [open, setOpen] = useState<S["AuditOut"] | null>(null);
  const q = usePages<S["AuditOut"]>("audit", "/audit", { action, decision }, { cursorParam: "before_seq" });
  const verify = useMutation({ mutationFn: () => api<Verification>("/audit/verify") });
  const save = useMutation({ mutationFn: (format: "csv" | "json") => download(`/audit/export${query({ format, action, decision })}`, `agentguard-audit.${format === "json" ? "ndjson" : "csv"}`) });
  const v = verify.data;
  return (
    <>
      <PageHeader title="Audit Logs" description="Append-only and hash-chained, so edits are evident. That is not the same as immutable storage: keep a copy of the head hash elsewhere.">
        <Select label="Action" value={action} onChange={setAction} options={ACTIONS} />
        <Select label="Decision" value={decision} onChange={setDecision} options={[{ value: "all", label: "All decisions" }, "allow", "redact", "require_approval", "block"]} />
        <Button size="sm" variant="outline" disabled={save.isPending} onClick={() => save.mutate("csv")}>Export CSV</Button>
        <Button size="sm" variant="outline" disabled={save.isPending} onClick={() => save.mutate("json")}>Export JSON</Button>
        <Button size="sm" disabled={verify.isPending} onClick={() => verify.mutate()}>{verify.isPending ? "Verifying" : "Verify chain"}</Button>
      </PageHeader>
      <FormError error={verify.error ?? save.error} />
      {v && (
        <div role="status" className="bg-card mb-4 flex items-start gap-3 rounded-lg border px-4 py-3">
          {v.valid ? <ShieldCheck className="text-allow-ink size-5" aria-hidden /> : <ShieldX className="text-block-ink size-5" aria-hidden />}
          <div className="min-w-0">
            <p className="font-medium">{v.valid ? `Chain intact: ${number(v.events)} events verified` : `Chain broken: ${v.problem}`}</p>
            <p className="text-muted-foreground truncate font-mono text-xs">head {v.head_seq} {v.head_hash}</p>
            {v.pruned_through > 0 && <p className="text-muted-foreground text-xs">Retention removed events up to {number(v.pruned_through)}.</p>}
          </div>
        </div>
      )}
      <Panel flush>
        <Async query={q} isEmpty={(d) => !d.length} empty={<Empty title="No matching audit events" />}>
          {(items) => (
            <Table label="Audit events" head={[{ label: "No.", right: true }, "Time", "Action", "Decision", "Actor", "Request"]}>
              {items.map((e) => (
                <Row key={e.id} onClick={() => setOpen(e)}>
                  <Cell right className="text-muted-foreground">{e.seq}</Cell>
                  <Cell><Time iso={e.created_at} absolute /></Cell>
                  <Cell mono><button type="button" className="hover:underline" onClick={() => setOpen(e)}>{e.action}</button></Cell>
                  <Cell>{e.decision && <DecisionTag decision={e.decision} />}</Cell>
                  <Cell mono className="text-muted-foreground">{e.actor.length > 22 ? `${e.actor.slice(0, 22)}…` : e.actor}</Cell>
                  <Cell mono>{e.request_id && <TextLink href={`/requests/${e.request_id}`}>{e.request_id.slice(0, 8)}</TextLink>}</Cell>
                </Row>
              ))}
            </Table>
          )}
        </Async>
        <More query={q} />
      </Panel>
      <Sheet open={open !== null} onOpenChange={(o) => !o && setOpen(null)}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-xl" aria-describedby={undefined}><SheetHeader><SheetTitle>{open?.action}</SheetTitle></SheetHeader><div className="px-4 pb-6">{open && <Json value={open} />}</div></SheetContent>
      </Sheet>
    </>
  );
}
