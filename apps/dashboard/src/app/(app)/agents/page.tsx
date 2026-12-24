"use client";

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { AgentDialog } from "@/components/agent-form";
import { Async, Cell, Empty, PageHeader, Panel, Row, Select, StateTag, Table, TextLink, Time } from "@/components/common";
import { Button } from "@/components/ui/button";
import { api, query, type S } from "@/lib/api";
import { words } from "@/lib/format";
import { useSession } from "@/lib/session";

export default function AgentsPage() {
  const { can } = useSession();
  const [environment, setEnvironment] = useState("all");
  const q = useQuery({ queryKey: ["agents", environment], queryFn: () => api<S["AgentOut"][]>(`/agents${query({ environment })}`) });
  const add = can("agents:write") && <AgentDialog><Button size="sm">Register agent</Button></AgentDialog>;
  return (
    <>
      <PageHeader title="Agents" description="An agent can only call the tools you grant it.">
        <Select label="Environment" value={environment} onChange={setEnvironment} options={[{ value: "all", label: "All environments" }, "development", "staging", "production"]} />{add}
      </PageHeader>
      <Panel flush>
        <Async query={q} isEmpty={(d) => !d.length} empty={<Empty title="No agents yet" action={add}>Register one, grant it tools, then create an API key for it.</Empty>}>
          {(items) => (
            <Table label="Agents" head={["Agent", "Status", "Environment", "Framework", { label: "Tools", right: true }, { label: "Policies", right: true }, { label: "Risk threshold", right: true }, "Last active"]}>
              {items.map((a) => (
                <Row key={a.id}>
                  <Cell><TextLink href={`/agents/${a.id}`}>{a.name}</TextLink><span className="text-muted-foreground ml-2 font-mono text-xs">{a.slug}</span></Cell>
                  <Cell><StateTag state={a.status} /></Cell>
                  <Cell>{words(a.environment ?? "")}</Cell>
                  <Cell>{a.framework}</Cell>
                  <Cell right>{a.tools?.length ?? 0}</Cell>
                  <Cell right>{a.policy_ids?.length ?? 0}</Cell>
                  <Cell right>{a.risk_threshold?.toFixed(2)}</Cell>
                  <Cell><Time iso={a.last_activity_at} /></Cell>
                </Row>
              ))}
            </Table>
          )}
        </Async>
      </Panel>
    </>
  );
}
