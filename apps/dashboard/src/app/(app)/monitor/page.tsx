"use client";

import { useQuery } from "@tanstack/react-query";
import { Pause, Play } from "lucide-react";
import { useMemo, useState } from "react";
import { Cell, DecisionTag, Empty, Failure, LevelTag, Loading, PageHeader, Panel, Row, Select, Table, Tag, Time } from "@/components/common";
import { RequestDetail } from "@/components/request-detail";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api, type S } from "@/lib/api";
import { ms } from "@/lib/format";
import { useLiveEvents } from "@/lib/live";

const LABEL = { connecting: "Connecting", live: "Live", reconnecting: "Reconnecting" } as const;

export default function MonitorPage() {
  const [paused, setPaused] = useState(false);
  const [decision, setDecision] = useState("all");
  const [text, setText] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const { events, held, connection, missed, dismissMissed } = useLiveEvents(paused);
  const history = useQuery({ queryKey: ["requests", "recent"], queryFn: () => api<S["Page_RequestOut_"]>("/gateway/requests?limit=100"), staleTime: Infinity });

  const rows = useMemo(() => {
    const seen = new Set(events.map((e) => e.id));
    const all: S["RequestOut"][] = [...events, ...(history.data?.items ?? []).filter((r) => !seen.has(r.id))];
    const needle = text.trim().toLowerCase();
    return all.filter((r) => (decision === "all" || r.decision === decision) && (!needle || `${r.agent_name} ${r.tool_name} ${r.environment}`.toLowerCase().includes(needle)));
  }, [events, history.data, decision, text]);

  return (
    <>
      <PageHeader title="Live Monitor" description="Every request as the gateway decides it.">
        <span role="status"><Tag tone={connection === "live" ? "allow" : "approval"}><span className="size-1.5 rounded-full bg-current" aria-hidden />{paused ? "Paused" : LABEL[connection]}</Tag></span>
        <Input aria-label="Filter by agent, tool or environment" placeholder="Agent, tool, environment" className="h-8 w-52" value={text} onChange={(e) => setText(e.target.value)} />
        <Select label="Decision" value={decision} onChange={setDecision} options={[{ value: "all", label: "All decisions" }, { value: "allow", label: "Allowed" }, { value: "redact", label: "Redacted" }, { value: "require_approval", label: "Needs approval" }, { value: "block", label: "Blocked" }]} />
        <Button size="sm" variant="outline" onClick={() => setPaused(!paused)}>{paused ? <Play /> : <Pause />}{paused ? (held ? `Resume, ${held} new` : "Resume") : "Pause"}</Button>
      </PageHeader>
      {missed && <p className="bg-approval/12 text-approval-ink mb-3 flex justify-between rounded-md px-3 py-2 text-xs">Some events were dropped from the live buffer while you were disconnected. They are still in the audit log.<button type="button" className="underline" onClick={dismissMissed}>Dismiss</button></p>}
      <Panel flush>
        {history.isPending ? <Loading /> : history.error ? <Failure error={history.error} retry={() => void history.refetch()} /> : rows.length === 0 ? (
          <Empty title={events.length || history.data.items.length ? "No request matches these filters" : "Waiting for the first request"}>Requests appear here the moment an agent calls the gateway.</Empty>
        ) : (
          <Table label="Gateway requests" head={["Time", "Agent", "Tool", "Environment", "Decision", "Risk", { label: "Gateway", right: true }]}>
            {rows.map((r) => (
              <Row key={r.id} onClick={() => setOpen(r.id)} selected={open === r.id}>
                <Cell><Time iso={r.created_at} absolute /></Cell>
                <Cell>{r.agent_name}</Cell>
                <Cell mono><button type="button" className="hover:underline" onClick={() => setOpen(r.id)}>{r.tool_name}</button></Cell>
                <Cell className="text-muted-foreground">{r.environment}</Cell>
                <Cell><DecisionTag decision={r.decision} /></Cell>
                <Cell><LevelTag level={r.risk_level} score={r.risk_score} /></Cell>
                <Cell right>{ms(r.gateway_ms)}</Cell>
              </Row>
            ))}
          </Table>
        )}
      </Panel>
      <Sheet open={open !== null} onOpenChange={(o) => !o && setOpen(null)}>
        <SheetContent className="w-full gap-0 overflow-y-auto sm:max-w-3xl" aria-describedby={undefined}>
          <SheetHeader className="border-b"><SheetTitle>Request</SheetTitle></SheetHeader>
          <div className="p-4">{open && <RequestDetail id={open} />}</div>
        </SheetContent>
      </Sheet>
    </>
  );
}
