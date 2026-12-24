"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "next/navigation";
import { Async, Cell, Empty, FormError, PageHeader, Panel, Row, StateTag, Table, TextLink, Time } from "@/components/common";
import { Button } from "@/components/ui/button";
import { api, type S } from "@/lib/api";
import { useSession } from "@/lib/session";

export default function PoliciesPage() {
  const { can } = useSession();
  const router = useRouter();
  const client = useQueryClient();
  const q = useQuery({ queryKey: ["policies"], queryFn: () => api<S["PolicyOut"][]>("/policies") });
  const create = useMutation({
    mutationFn: () => {
      const names = new Set(q.data?.map((p) => p.name));
      let n = 1;
      while (names.has(`new-policy-${n}`)) n++;
      return api<S["PolicyDetail"]>("/policies", { body: { source: `name: new-policy-${n}\nrules:\n  - tool: database.write\n    action: require_approval\n    reason: Writes need a reviewer\n` } });
    },
    onSuccess: async (p) => { await client.invalidateQueries({ queryKey: ["policies"] }); router.push(`/policies/${p.id}`); },
  });
  const add = can("policies:write") && <Button size="sm" disabled={create.isPending || !q.data} onClick={() => create.mutate()}>New policy</Button>;
  return (
    <>
      <PageHeader title="Policies" description="Deterministic rules, evaluated by Open Policy Agent before any tool runs. A block here cannot be overridden by a detector or an approval.">{add}</PageHeader>
      <FormError error={create.error} />
      <Panel flush>
        <Async query={q} isEmpty={(d) => !d.length} empty={<Empty title="No policies yet" action={add}>Without one, tool grants, detectors and risk thresholds still protect every call.</Empty>}>
          {(items) => (
            <Table label="Policies" head={["Policy", "Status", "Enforced version", "Latest version", "Applies to", "Updated"]}>
              {items.map((p) => (
                <Row key={p.id}>
                  <Cell><TextLink href={`/policies/${p.id}`}>{p.name}</TextLink><p className="text-muted-foreground max-w-md truncate text-xs">{p.description}</p></Cell>
                  <Cell><StateTag state={p.status} /></Cell>
                  <Cell>{p.active_version ? `Version ${p.active_version}` : "None"}</Cell>
                  <Cell>Version {p.latest_version}</Cell>
                  <Cell>{p.applies_to_all ? "Every agent" : `${p.agent_ids?.length ?? 0} agent${p.agent_ids?.length === 1 ? "" : "s"}`}</Cell>
                  <Cell><Time iso={p.updated_at} /></Cell>
                </Row>
              ))}
            </Table>
          )}
        </Async>
      </Panel>
    </>
  );
}
