# API

Base path `/api/v1`. Interactive documentation is served at `/docs` outside production, and the schema is committed as [openapi.json](../packages/shared-types/openapi.json).

**Authentication.** Agents send `Authorization: Bearer ag_…`. The dashboard uses HTTP-only cookies; unsafe methods must come from an allowed origin, and `X-Workspace-ID` selects the workspace.

## Gateway

| Call | Purpose |
|---|---|
| `POST /gateway/execute` | Decide, and run the registered handler if allowed |
| `POST /gateway/evaluate` | Decide only, for tools in your own process |
| `POST /gateway/requests/{id}/output` | Inspect an external tool's result |
| `GET /gateway/requests/{id}` and `/trace` | Read a decision and its stages |

```bash
curl -X POST http://localhost:8000/api/v1/gateway/execute \
  -H "Authorization: Bearer $AGENTGUARD_API_KEY" -H "Content-Type: application/json" \
  -H "Idempotency-Key: order-1042-read" \
  -d '{"agent_id": "demo-agent", "tool": "database.read", "arguments": {"resource": "public_records"}}'
```

Every decision answers 200, including `block`. Read `decision`: only `allow` and `redact` permit the action. With `redact`, use `redacted_arguments`.

**Approvals.** `require_approval` includes `approval.id`. Poll `GET /approvals/{id}`; once it is `approved`, send the identical request again with `approval_id`. It works once.

**Idempotency.** An `Idempotency-Key` runs at most once per agent. A repeat returns the first result with `replayed: true`, and its output in the redacted form that was stored. Reusing a key for a different request answers 409.

## Everything else

| Area | Endpoints |
|---|---|
| Accounts | `/auth/register`, `login`, `refresh`, `logout`, `me` |
| Workspaces | `/workspaces`, `/workspaces/{id}`, `/workspaces/{id}/members`, `/api-keys`, `/sensitive-tokens/reveal` |
| Registry | `/agents`, `/agents/{id}/activity`, `/tools`, `/tools/handlers` |
| Policies | `/policies`, plus `validate`, `simulate`, `activate`, `rollback`, `versions` |
| Review | `/approvals`, plus `approve`, `reject`, `request-clarification`, `clarify` |
| Monitoring | `/events`, `/events/stream`, `/incidents`, `/analytics/overview`, `latency`, `security` |
| Audit | `/audit`, `/audit/verify`, `/audit/export` |
| Benchmarks | `/benchmarks`, `/benchmarks/run`, `/benchmarks/{id}/results`, `export` |
| Operations | `/health/live`, `/health/ready`, `/metrics` (operator token) |

## Conventions

- **Errors** always look like `{"error": {"code", "message", "request_id", "details"}}` and never repeat the rejected input. 401 not signed in, 403 not permitted, 404 missing or in another workspace, 409 conflict, 422 invalid, 429 limited (see `Retry-After`), 503 a dependency is down and nothing ran.
- **Correlation.** Send `X-Request-ID` or receive a generated one. It appears in logs and traces.
- **Lists** use `limit` and `cursor`; pass `next_cursor` back unchanged.
- **Compatibility.** Within `/api/v1`, fields and endpoints may be added, not removed or changed. Clients should ignore unknown fields and treat an unknown decision as a refusal.
