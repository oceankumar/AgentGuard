"use client";

import { useState } from "react";
import { Async, Cell, Empty, LevelTag, PageHeader, Panel, Row, Select, StateTag, Table, TextLink, Time } from "@/components/common";
import { More } from "@/components/more";
import type { S } from "@/lib/api";
import { usePages } from "@/lib/pages";

export default function IncidentsPage() {
  const [status, setStatus] = useState("all");
  const q = usePages<S["IncidentOut"]>("incidents", "/incidents", { status }, { refetchInterval: 15_000 });
  return (
    <>
      <PageHeader title="Incidents" description="Repeated findings of one kind, for one agent and tool, are grouped until someone closes them.">
        <Select label="Status" value={status} onChange={setStatus} options={[{ value: "all", label: "All statuses" }, "open", "investigating", "resolved", "false_positive"]} />
      </PageHeader>
      <Panel flush>
        <Async query={q} isEmpty={(d) => !d.length} empty={<Empty title="No incidents">Blocked or high-severity requests open an incident automatically.</Empty>}>
          {(items) => (
            <Table label="Incidents" head={["Incident", "Severity", "Status", { label: "Requests", right: true }, "First seen", "Last seen"]}>
              {items.map((i) => (
                <Row key={i.id}>
                  <Cell><TextLink href={`/incidents/${i.id}`}>{i.title}</TextLink></Cell>
                  <Cell><LevelTag level={i.severity} /></Cell>
                  <Cell><StateTag state={i.status} /></Cell>
                  <Cell right>{i.event_count}</Cell>
                  <Cell><Time iso={i.first_seen_at} /></Cell>
                  <Cell><Time iso={i.last_seen_at} /></Cell>
                </Row>
              ))}
            </Table>
          )}
        </Async>
        <More query={q} />
      </Panel>
    </>
  );
}
