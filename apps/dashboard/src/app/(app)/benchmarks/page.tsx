"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Async, Cell, Empty, FormError, PageHeader, Panel, Row, Select, StateTag, Table, TextLink } from "@/components/common";
import { Button } from "@/components/ui/button";
import { api, type S } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useSession } from "@/lib/session";

export default function BenchmarksPage() {
  const { can } = useSession();
  const client = useQueryClient();
  const [suite, setSuite] = useState("quick");
  const q = useQuery({
    queryKey: ["benchmarks"], queryFn: () => api<S["RunOut"][]>("/benchmarks"),
    refetchInterval: (x) => (x.state.data?.some((r) => r.status === "queued" || r.status === "running") ? 1500 : false),
  });
  const run = useMutation({ mutationFn: () => api("/benchmarks/run", { body: { suite } }), onSuccess: () => client.invalidateQueries({ queryKey: ["benchmarks"] }) });
  const text = (r: S["RunOut"], k: string) => String(r.config[k] ?? "");
  return (
    <>
      <PageHeader title="Benchmarks" description="Measured results only. Published reports come from benchmarks/reports in the repository; the suites here run on your worker.">
        {can("benchmarks:run") && (
          <>
            <Select label="Suite" value={suite} onChange={setSuite} options={[{ value: "quick", label: "Injection, synthetic test families" }, { value: "sensitive", label: "Sensitive data" }, { value: "authorization", label: "Policy decisions" }]} />
            <Button size="sm" disabled={run.isPending} onClick={() => run.mutate()}>Run suite</Button>
          </>
        )}
      </PageHeader>
      <FormError error={run.error} />
      <Panel flush className="mt-3">
        <Async query={q} isEmpty={(d) => !d.length} empty={<Empty title="No benchmark runs yet">Run a suite above, or import the published reports with make seed.</Empty>}>
          {(items) => (
            <Table label="Benchmark runs" head={["Benchmark", "Status", "Dataset", "Source", "Date"]}>
              {items.map((r) => (
                <Row key={r.id}>
                  <Cell><TextLink href={`/benchmarks/${r.id}`}>{r.name}</TextLink></Cell><Cell><StateTag state={r.status} /></Cell>
                  <Cell className="text-muted-foreground">{text(r, "dataset") || text(r, "tool") || "n/a"}{text(r, "split") && `, ${text(r, "split")} split`}</Cell>
                  <Cell>{text(r, "source") === "report" ? "Repository report" : "Run here"}</Cell><Cell className="whitespace-nowrap">{dateTime(r.finished_at ?? r.created_at)}</Cell>
                </Row>
              ))}
            </Table>
          )}
        </Async>
      </Panel>
    </>
  );
}
