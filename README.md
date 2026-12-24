# AgentGuard

A security gateway that sits between AI agents and the tools they use. It decides on every tool call before it runs, redacts what should not leave, asks a person when it should, and keeps a tamper-evident record.

It works with any model or framework: agents call it through a Python or TypeScript SDK, plain HTTP, or an MCP proxy.

![Overview of the demo workspace](docs/images/overview.png)

## What it does

- **Enforces.** Agents can call only the tools they were granted, with arguments that match a schema. YAML policies, evaluated by Open Policy Agent, restrict tools, parameters, destinations, environments, times and quotas.
- **Detects.** Rules, a local classifier and provenance checks look for prompt injection in arguments and in tool output. Credentials, cards and identifiers are blocked or masked.
- **Asks.** Risky calls wait for a reviewer. An approval covers exactly one run of exactly that request.
- **Shows.** Live monitoring, a trace of every decision, incidents, analytics, and a hash-chained audit log.

Detection is evidence, not permission: no detector can override a policy block. If a component that enforcement depends on is down, requests are refused.

## Measured results

<!-- results -->
|  | Measured |
| --- | ---: |
| Prompt-injection recall | 94.8% on 7,103 held-out cases (goal: 95%) |
| False-positive rate | 3.1% (goal: below 3%) |
| Policy decisions as expected | 5,000 of 5,000 |
| P95 gateway overhead | 43 ms with 10 concurrent agents, 404 ms with 100 |
| Throughput | 304 requests/s with 100 agents, on one laptop |
<!-- /results -->

Read [docs/benchmarks.md](docs/benchmarks.md) for the method, weak spots and raw data. AgentGuard does not stop every attack; the [threat model](docs/threat-model.md) says what remains.

## Try it

You need Docker, Node 22 or newer, Python 3.12 or 3.13, and `make`.

```bash
make setup
```

```bash
make dev
```

Then, in a second terminal, add demo agents, policies and traffic:

```bash
make seed
```

Open http://localhost:3000 and sign in as `demo@example.com` with `AGENTGUARD_DEMO_PASSWORD` from `.env`. The **Playground** has ready-made attacks to send. To run everything in containers instead, use `make up`.

## Use it

```python
from agentguard import AgentGuard

guard = AgentGuard(api_key="…", endpoint="http://localhost:8000", agent_id="demo-agent")

result = guard.execute("database.read", {"resource": "public_records"})
print(result.decision, result.output)


@guard.protect("crm.lookup")  # your own function, run only if allowed
def lookup(email: str) -> dict: ...
```

```typescript
import { AgentGuard } from "@agentguard/sdk";

const guard = new AgentGuard({ apiKey: process.env.AGENTGUARD_API_KEY!, agentId: "demo-agent" });
const result = await guard.execute({ tool: "database.read", arguments: { resource: "public_records" } });
```

The packages are not published yet; install them from this repository. For existing MCP servers, put the [MCP proxy](packages/mcp-proxy) in front.

| Example | Shows |
|---|---|
| [basic-agent](examples/basic-agent) | Hosted tools, guarded functions, refusals |
| [langgraph-agent](examples/langgraph-agent) | One guarded node in a LangGraph graph |
| [protected-rag](examples/protected-rag) | Dropping poisoned documents during retrieval |
| [mcp-agent](examples/mcp-agent) | An MCP client, the proxy and an upstream server |
| [typescript-agent](examples/typescript-agent) | The TypeScript SDK |

None of them needs a model or an API key from a provider. After `make seed`, run them all with `make examples`.

## How it works

```mermaid
flowchart LR
  A[Agent] --> G[Gateway]
  C[MCP client] --> P[MCP proxy] --> G
  G -->|1 grant, schema, budget| G
  G -->|2 policy| O[OPA]
  G -->|3 inspect, score| S[Detectors]
  G -->|4 record| D[(Postgres)]
  G -->|5 run, inspect output| T[Tool]
  H[Reviewer] --> W[Dashboard] --> G
```

The decision and its audit event are on record before the tool starts. [Architecture](docs/architecture.md) follows a request step by step.

![Trace of a blocked request](docs/images/trace.png)

## Documentation

[Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Policies](docs/policies.md) · [API](docs/api.md) · [Python SDK](packages/sdk-python) · [TypeScript SDK](packages/sdk-typescript) · [MCP proxy](packages/mcp-proxy) · [Audit log](docs/audit-log.md) · [Deployment](docs/deployment.md) · [Benchmarks](docs/benchmarks.md) · [Troubleshooting](docs/troubleshooting.md) · [Decisions](docs/adr)

**Built with** FastAPI, SQLAlchemy, Postgres, Redis, Open Policy Agent, ONNX Runtime, Next.js, Tailwind CSS, shadcn/ui, TanStack Query, Recharts and React Flow.

## Roadmap

- Row-level security in Postgres as a second isolation layer
- Better detection of short, mild injections, with fewer false alarms on trigger words
- Names and addresses in sensitive-data detection, through a Presidio adapter
- An isolated runner for code execution
- MCP resources and prompts in the proxy
- Single sign-on

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

Licensed under [Apache 2.0](LICENSE).
