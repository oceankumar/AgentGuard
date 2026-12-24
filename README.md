<div align="center">

# AgentGuard

**A security gateway between AI agents and the tools they use.**

Checks every tool call before it runs, redacts what should not leave, asks a person when it should, and keeps a tamper-evident record.

[![CI](https://github.com/oceankumar/AgentGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/oceankumar/AgentGuard/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

[Quick start](#quick-start) · [Use it in your agent](#use-it-in-your-agent) · [Results](#measured-results) · [Documentation](#documentation)

</div>

![Overview of the demo workspace](docs/images/overview.png)

## Why

An agent that can send email, query databases and call APIs can also be talked into misusing them, by a user or by a web page it reads. Prompts cannot enforce limits. AgentGuard does, outside the model, for any model or framework.

| | |
|---|---|
| **Enforce** | Agents can call only the tools they were granted, with arguments that match a schema. YAML policies on Open Policy Agent restrict parameters, destinations, environments, times and quotas. |
| **Detect** | Rules, a local classifier and provenance checks look for prompt injection in arguments and tool output. Credentials, cards and identifiers are blocked or masked. |
| **Approve** | Risky calls wait for a reviewer. An approval covers exactly one run of exactly that request. |
| **Observe** | Live monitoring, a trace of every decision, incidents, analytics and a hash-chained audit log. |

Detection is evidence, not permission: no detector can override a policy block. If a component that enforcement depends on is down, requests are refused.

## Quick start

You need Docker, Node 22 or newer, Python 3.12 or 3.13, and `make`.

```bash
git clone https://github.com/oceankumar/AgentGuard.git && cd AgentGuard
```

```bash
make setup
```

```bash
make dev
```

In a second terminal, add demo agents, policies and traffic:

```bash
make seed
```

Open http://localhost:3000 and sign in as `demo@example.com`. The password is `AGENTGUARD_DEMO_PASSWORD` in the generated `.env`. The **Playground** has ready-made attacks to send.

To run everything in containers instead, use `make up`.

## Use it in your agent

**Python**

```python
from agentguard import AgentGuard

guard = AgentGuard(api_key="…", endpoint="http://localhost:8000", agent_id="demo-agent")

result = guard.execute("database.read", {"resource": "public_records"})
print(result.decision, result.output)


@guard.protect("crm.lookup")  # your own function, run only if allowed
def lookup(email: str) -> dict: ...
```

**TypeScript**

```typescript
import { AgentGuard } from "@agentguard/sdk";

const guard = new AgentGuard({ apiKey: process.env.AGENTGUARD_API_KEY!, agentId: "demo-agent" });
const result = await guard.execute({ tool: "database.read", arguments: { resource: "public_records" } });
```

**Policy**

```yaml
name: production-write-protection
environment: production
rules:
  - { tool: database.write, action: require_approval }
  - { tool: database.delete, action: block }
```

For existing MCP servers, put the [MCP proxy](packages/mcp-proxy) in front. The packages are not on PyPI or npm yet; install them from this repository.

| Example | Shows |
|---|---|
| [basic-agent](examples/basic-agent) | Hosted tools, guarded functions, refusals |
| [langgraph-agent](examples/langgraph-agent) | One guarded node in a LangGraph graph |
| [protected-rag](examples/protected-rag) | Dropping poisoned documents during retrieval |
| [mcp-agent](examples/mcp-agent) | An MCP client, the proxy and an upstream server |
| [typescript-agent](examples/typescript-agent) | The TypeScript SDK |

None of them needs a model or a provider's API key. After `make seed`, run them all with `make examples`.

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

## Screenshots

| Trace of a blocked request | Playground |
|---|---|
| ![Trace](docs/images/trace.png) | ![Playground](docs/images/playground.png) |
| **Policy editor and simulator** | **Approval queue** |
| ![Policy editor](docs/images/policy-editor.png) | ![Approvals](docs/images/approvals.png) |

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

The [benchmark report](docs/benchmarks.md) has the method, the weak spots and the raw data. AgentGuard does not stop every attack; the [threat model](docs/threat-model.md) says what remains.

## Documentation

| Understand | Use | Operate |
|---|---|---|
| [Architecture](docs/architecture.md) | [Policies](docs/policies.md) | [Deployment](docs/deployment.md) |
| [Threat model](docs/threat-model.md) | [API](docs/api.md) | [Audit log](docs/audit-log.md) |
| [Design decisions](docs/adr) | [Python SDK](packages/sdk-python) | [Troubleshooting](docs/troubleshooting.md) |
| [Benchmarks](docs/benchmarks.md) | [TypeScript SDK](packages/sdk-typescript) | [Security policy](SECURITY.md) |

**Built with** FastAPI, SQLAlchemy, Postgres, Redis, Open Policy Agent, ONNX Runtime, Next.js, Tailwind CSS, shadcn/ui, TanStack Query, Recharts and React Flow.

## Roadmap

- Better detection of short, mild injections, with fewer false alarms on trigger words
- Row-level security in Postgres as a second isolation layer
- Names and addresses in sensitive-data detection, through a Presidio adapter
- An isolated runner for code execution
- MCP resources and prompts in the proxy
- Single sign-on

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

Licensed under [Apache 2.0](LICENSE).
