# AgentGuard MCP proxy

Sits between an MCP client and your MCP servers. Every tool call is decided by AgentGuard before it is forwarded, and every result is inspected before it is returned.

```yaml
# proxy.yaml
endpoint: http://localhost:8000
agent_id: demo-agent
wait_for_approval_s: 0 # above 0, hold the call open for a reviewer
upstreams:
  - name: crm
    command: python
    args: [crm_server.py]
    env: { CRM_TOKEN: "${CRM_TOKEN}" }
    tools: [lookup, update] # nothing else is exposed
```

```bash
AGENTGUARD_API_KEY=… agentguard-mcp-proxy proxy.yaml
```

Clients see `crm.lookup` and `crm.update`. Register both in AgentGuard under those names, with the `external` handler, and grant them to the agent.

- **Transport.** The proxy serves stdio. Upstreams use stdio (`command`) or streamable HTTP (`url`).
- **Credentials.** An upstream process receives only the variables listed under `env`, never the AgentGuard key.
- **Descriptions** from upstreams are marked as unverified and never affect a decision.
- **Refusals** are tool errors with structured content: `{"agentguard": {"status": "blocked" | "approval_required" | "output_withheld" | "unavailable" | "tool_failed", …}}`.
- **Non-text results** such as images are removed, because they cannot be inspected.
- **No decision, no call.** If the gateway is unreachable, nothing is forwarded.

Resources and prompts are not proxied in this version. A runnable demonstration is in [examples/mcp-agent](../../examples/mcp-agent).
