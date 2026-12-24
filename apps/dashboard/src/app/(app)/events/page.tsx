"use client";

import { useState } from "react";
import { Async, Cell, Empty, LevelTag, PageHeader, Panel, Row, Select, Table, TextLink, Time } from "@/components/common";
import { More } from "@/components/more";
import type { S } from "@/lib/api";
import { words } from "@/lib/format";
import { usePages } from "@/lib/pages";

const CATEGORIES = ["prompt_injection", "indirect_prompt_injection", "sensitive_data", "policy_violation", "unauthorized_action", "invalid_request", "budget_exceeded", "system"];

export default function EventsPage() {
  const [severity, setSeverity] = useState("all");
  const [category, setCategory] = useState("all");
  const q = usePages<S["EventOut"]>("events", "/events", { severity, category }, { refetchInterval: 15_000 });
  return (
    <>
      <PageHeader title="Security Events" description="Individual findings from detectors, authorization and policy. A finding is evidence, not proof of intent.">
        <Select label="Category" value={category} onChange={setCategory} options={[{ value: "all", label: "All categories" }, ...CATEGORIES]} />
        <Select label="Severity" value={severity} onChange={setSeverity} options={[{ value: "all", label: "All severities" }, "critical", "high", "medium", "low"]} />
      </PageHeader>
      <Panel flush>
        <Async query={q} isEmpty={(d) => !d.length} empty={<Empty title="No security events">Findings appear when a request is denied or a detector reports something.</Empty>}>
          {(items) => (
            <Table label="Security events" head={["When", "Severity", "Category", "Finding", "Rule", { label: "Confidence", right: true }]}>
              {items.map((e) => (
                <Row key={e.id}>
                  <Cell><Time iso={e.created_at} /></Cell>
                  <Cell><LevelTag level={e.severity} /></Cell>
                  <Cell className="whitespace-nowrap">{words(e.category)}</Cell>
                  <Cell className="max-w-lg"><TextLink href={`/requests/${e.request_id}`}>{e.message}</TextLink></Cell>
                  <Cell mono className="text-muted-foreground">{e.rule}</Cell>
                  <Cell right>{e.confidence.toFixed(2)}</Cell>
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
