# AgentGuard for Python

```python
from agentguard import AgentGuard

guard = AgentGuard(api_key="…", endpoint="http://localhost:8000", agent_id="demo-agent")
result = guard.execute("database.read", {"resource": "public_records"})
print(result.decision, result.output)
```

`AsyncAgentGuard` has the same methods as coroutines.

**Guard your own function.** It runs only after AgentGuard allows the call, receives redacted arguments when policy asks for that, and returns inspected output:

```python
@guard.protect("crm.lookup")
def lookup(email: str) -> dict: ...
```

**Pass along what the agent has read,** so that actions steered by external text can be recognised:

```python
guard.execute("email.send", {...}, untrusted_content=[("https://example.com", page_text)])
```

**Wait for a reviewer** for up to two minutes, then run the approved request:

```python
guard.execute("database.write", {...}, wait_for_approval=120)
```

| Error | Meaning |
|---|---|
| `ActionBlocked`, `ApprovalRequired` | Raised by `protect`; `execute` and `evaluate` return these as decisions |
| `ApprovalRejected`, `ApprovalTimeout` | The reviewer said no, or nobody answered |
| `OutputWithheld` | The tool ran, but its output looked like an injection |
| `ApiError`, `ConnectionFailed` | No decision was made. Treat the action as denied |

**Retries.** Connection failures and 429, 502, 503 and 504 are retried twice. `execute` always sends an idempotency key, so a retry cannot run the tool twice. Calls that consume an approval without such a key are never repeated.
