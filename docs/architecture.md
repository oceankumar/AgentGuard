# Architecture

```mermaid
flowchart LR
  A[Agent] -->|SDK or HTTP| G
  M[MCP client] --> P[MCP proxy] --> G
  P --> U[Upstream MCP servers]
  subgraph Trusted
    G[Gateway] --> O[OPA]
    G --> D[(Postgres)]
    G --> R[(Redis)]
    G --> T[Built-in tool handlers]
    W[Worker] --> D
    W --> R
  end
  B[Browser] --> N[Dashboard] --> G
```

| Component | Responsibility | Code |
|---|---|---|
| Gateway | Authentication, decisions, execution, API | [apps/gateway](../apps/gateway) |
| Worker | Expiry, retention, rollups, audit anchors, benchmark runs | [apps/worker](../apps/worker) |
| Security engines | Detection, redaction, risk, policy documents | [security](../security) |
| OPA | Evaluates the Rego module | [security/rego](../security/rego) |
| Dashboard | Next.js application and same-origin API proxy | [apps/dashboard](../apps/dashboard) |
| MCP proxy | Guards existing MCP servers | [packages/mcp-proxy](../packages/mcp-proxy) |

## Life of a request

```mermaid
sequenceDiagram
  participant A as Agent
  participant G as Gateway
  participant R as Redis
  participant O as OPA
  participant D as Postgres
  participant T as Tool
  A->>G: execute(tool, arguments)
  G->>D: API key, agent, tool grant, policies
  G->>R: count the request
  G->>G: grant, environment, schema, destination, budgets
  G->>O: deterministic rules
  G->>G: sensitive data, injection detection, risk
  G->>O: rules that depend on those signals
  G->>D: decision, findings, trace, incident, audit event (one commit)
  G->>D: seal the event into the hash chain
  alt allowed or redacted
    G->>T: run with a timeout
    G->>G: inspect the output
    G->>D: result and audit event
  end
  G-->>A: decision, output
```

Two properties follow from this order:

- **Nothing runs without a record.** The decision commits and its audit event is sealed before the tool starts. If either fails, the tool does not run.
- **Restrictions only accumulate.** Each stage can make the outcome stricter, and none can relax it. A low detector score cannot undo a policy block.

If the gateway dies while a tool runs, the request stays `executing` until the worker marks it failed with an unknown outcome. It is never retried automatically.

## Failure behaviour

| Unavailable | Effect |
|---|---|
| Postgres | 503. Nothing runs, because nothing can be recorded |
| Redis | 503. Limits cannot be checked |
| OPA | The request is recorded and blocked, if any policy applies to the agent |
| Semantic model | Rules-only detection; `/health/ready` reports `semantic_classifier: false` |
| Live event publishing | The request succeeds and the live view misses it; the database has the record |

## Data

Twenty-six tables, defined in [models.py](../apps/gateway/src/agentguard_gateway/models.py). Choices worth knowing:

- `execution_traces` holds one row per request, with its stages as a document, because they are only read together.
- An agent's last activity is derived from its requests. Updating a column on every call would serialise the agent's traffic on one row.
- Arguments and outputs are stored redacted. Credentials, cards, account numbers and government identifiers are masked even if a workspace allows them to pass.
- Tables are not partitioned. The benchmarks give no evidence that they need to be yet.
