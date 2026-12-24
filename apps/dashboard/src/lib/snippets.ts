export const pythonSnippet = (agent: string) => `import os
from agentguard import AgentGuard

guard = AgentGuard(
    api_key=os.environ["AGENTGUARD_API_KEY"],
    endpoint="http://localhost:8000",
    agent_id="${agent}",
)

result = guard.execute(
    "database.read",
    {"resource": "public_records", "limit": 5},
)
print(result.decision, result.output)

# Guard a function that runs in your own process
@guard.protect("demo.search")
def search(query: str) -> list[str]:
    ...`;

export const typescriptSnippet = (agent: string) => `import { AgentGuard } from "@agentguard/sdk";

// Server-side only: never ship an API key to a browser.
const guard = new AgentGuard({
  apiKey: process.env.AGENTGUARD_API_KEY!,
  endpoint: "http://localhost:8000",
  agentId: "${agent}",
});

const result = await guard.execute({
  tool: "database.read",
  arguments: { resource: "public_records", limit: 5 },
});
console.log(result.decision, result.output);`;

export const mcpSnippet = `endpoint: http://localhost:8000
agent_id: demo-agent
upstreams:
  - name: demo
    command: python
    args: [server.py]
    tools: [search]   # only these are exposed`;
