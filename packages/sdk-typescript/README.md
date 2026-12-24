# AgentGuard for TypeScript

For servers only. An API key lets its holder run tools, so the client refuses to start in a browser.

```typescript
import { AgentGuard } from "@agentguard/sdk";

const guard = new AgentGuard({ apiKey: process.env.AGENTGUARD_API_KEY!, agentId: "demo-agent" });
const result = await guard.execute({ tool: "database.read", arguments: { resource: "public_records" } });
console.log(result.decision, result.output);
```

**Guard your own function:**

```typescript
const lookup = guard.protect("crm.lookup", async ({ email }: { email: string }) => crm.find(email));
```

**Options per call:** `untrustedContent`, `waitForApprovalMs`, `idempotencyKey`, `sessionId`, `tokensUsed`, and `signal` to cancel.

**Errors.** `protect` throws `ActionBlockedError`, `ApprovalRequiredError` or `OutputWithheldError`. Waiting can throw `ApprovalRejectedError` or `ApprovalTimeoutError`. `ApiError` and `ConnectionError` mean no decision was made: treat the action as denied.

Retries follow the same rules as the Python SDK: only where repeating is safe, always with the same idempotency key.
