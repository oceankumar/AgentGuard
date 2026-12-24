"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Async, Cell, Code, Empty, Field, FormError, PageHeader, Panel, Row, Select, Table, Tag, Time } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, type S } from "@/lib/api";
import { useSession } from "@/lib/session";
import { mcpSnippet, pythonSnippet, typescriptSnippet } from "@/lib/snippets";

function NewKey({ agents }: { agents: S["AgentOut"][] }) {
  const client = useQueryClient();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [agent, setAgent] = useState("any");
  const [days, setDays] = useState("90");
  const create = useMutation({
    mutationFn: () => api<S["KeyCreated"]>("/api-keys", { body: { name, agent_id: agent === "any" ? null : agent, expires_in_days: days === "never" ? null : Number(days) } }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["keys"] }),
  });
  return (
    <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) { create.reset(); setName(""); } }}>
      <DialogTrigger asChild><Button size="sm">Create API key</Button></DialogTrigger>
      <DialogContent>
        <DialogHeader><DialogTitle>{create.data ? "Copy your key now" : "Create API key"}</DialogTitle><DialogDescription>{create.data ? "It is stored as a hash and cannot be shown again." : "Keys can call the gateway and read results. They can never approve requests or change settings."}</DialogDescription></DialogHeader>
        {create.data ? <Code>{create.data.key}</Code> : (
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
            <Field label="Name"><Input required value={name} onChange={(e) => setName(e.target.value)} placeholder="Production support agent" /></Field>
            <Field label="Agent" hint="Bind the key to one agent, so a leak cannot be used as another"><Select label="Agent" className="h-9 w-full" value={agent} onChange={setAgent} options={[...agents.map((a) => ({ value: a.id, label: a.name })), { value: "any", label: "Any agent in this workspace" }]} /></Field>
            <Field label="Expires"><Select label="Expires" className="h-9 w-full" value={days} onChange={setDays} options={[{ value: "30", label: "In 30 days" }, { value: "90", label: "In 90 days" }, { value: "365", label: "In a year" }, { value: "never", label: "Never" }]} /></Field>
            <FormError error={create.error} />
            <DialogFooter><Button type="submit" disabled={create.isPending}>Create key</Button></DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}

export default function IntegrationsPage() {
  const { can } = useSession();
  const client = useQueryClient();
  const manage = can("keys:write");
  const agents = useQuery({ queryKey: ["agents", "all"], queryFn: () => api<S["AgentOut"][]>("/agents") });
  const keys = useQuery({ queryKey: ["keys"], queryFn: () => api<S["KeyOut"][]>("/api-keys"), enabled: manage });
  const revoke = useMutation({ mutationFn: (id: string) => api(`/api-keys/${id}`, { method: "DELETE" }), onSuccess: () => client.invalidateQueries({ queryKey: ["keys"] }) });
  const slug = agents.data?.[0]?.slug ?? "my-agent";
  const nameOf = (id: string | null) => (id ? (agents.data?.find((a) => a.id === id)?.name ?? "Deleted agent") : "Any agent");
  return (
    <>
      <PageHeader title="Integrations" description="Connect an agent with an SDK, or put the MCP proxy in front of existing MCP servers.">{manage && agents.data && <NewKey agents={agents.data} />}</PageHeader>
      <div className="space-y-4">
        {manage && (
          <Panel title="API keys" flush>
            <FormError error={revoke.error} />
            <Async query={keys} isEmpty={(d) => !d.length} empty={<Empty title="No API keys yet">Each agent should have a key of its own.</Empty>}>
              {(items) => (
                <Table label="API keys" head={["Name", "Key", "Agent", "Scopes", "Last used", "Expires", ""]}>
                  {items.map((k) => (
                    <Row key={k.id}>
                      <Cell>{k.name}</Cell><Cell mono className="text-muted-foreground">ag_{k.prefix}_…</Cell><Cell>{nameOf(k.agent_id)}</Cell>
                      <Cell><span className="flex flex-wrap gap-1">{k.scopes.map((s) => <Tag key={s}>{s}</Tag>)}</span></Cell>
                      <Cell><Time iso={k.last_used_at} /></Cell><Cell>{k.expires_at ? <Time iso={k.expires_at} /> : "never"}</Cell>
                      <Cell right>{k.revoked_at ? <Tag tone="block">Revoked</Tag> : <Button size="sm" variant="ghost" disabled={revoke.isPending} onClick={() => revoke.mutate(k.id)}>Revoke</Button>}</Cell>
                    </Row>
                  ))}
                </Table>
              )}
            </Async>
          </Panel>
        )}
        <Panel title="Connect">
          <Tabs defaultValue="python">
            <TabsList><TabsTrigger value="python">Python</TabsTrigger><TabsTrigger value="typescript">TypeScript</TabsTrigger><TabsTrigger value="mcp">MCP proxy</TabsTrigger></TabsList>
            <TabsContent value="python" className="mt-3"><Code>{pythonSnippet(slug)}</Code></TabsContent>
            <TabsContent value="typescript" className="mt-3"><Code>{typescriptSnippet(slug)}</Code></TabsContent>
            <TabsContent value="mcp" className="mt-3 space-y-2"><p className="text-muted-foreground">Save this as proxy.yaml and point your MCP client at <code className="font-mono text-xs">agentguard-mcp-proxy proxy.yaml</code>. Register each tool here as <code className="font-mono text-xs">upstream.tool</code> with the external handler.</p><Code>{mcpSnippet}</Code></TabsContent>
          </Tabs>
        </Panel>
      </div>
    </>
  );
}
