# Threat model

## Trust boundaries

| Boundary | Trusted side | Untrusted side |
|---|---|---|
| Agent to gateway | Gateway | The agent, everything it says about itself, and all arguments |
| Tool output to agent | Output inspection | Tool results, documents, web pages |
| Upstream MCP server to proxy | Proxy configuration | Tool names, descriptions and results |
| Browser to dashboard | Session and role | Any origin outside the allowlist |
| Workspace to workspace | The bound session | Every other tenant |
| Runtime role to audit log | Database functions | The gateway process itself |

**Assumed attacker.** Controls content that an agent reads, or the agent itself through injection, or holds an account or API key in another workspace. **Not covered:** an attacker with the server's secret key, the database owner role, or root on the host.

## Threats and controls

| Threat | Control | Evidence |
|---|---|---|
| Prompt injection | Layered detection, provenance and taint checks, output inspection | [benchmarks](benchmarks.md) |
| Unauthorised tool calls | Deny by default, per-agent grants, strict argument schemas | `test_gateway.py` |
| Detector evasion | Detectors never grant anything; policy applies regardless | Rego tests, `test_block_beats_approval` |
| Cross-tenant access | Session-level scoping; foreign ids answer 404 | `test_isolation.py` |
| Credential exposure | Blocking, redaction, hashed keys, no payloads in logs or telemetry | `test_sensitive_values_never_reach_logs` |
| Request forgery to internal services | HTTPS only, host allowlist, public addresses only, address pinned after one lookup, no redirects | `test_ssrf_targets_are_refused` |
| Account takeover | Argon2id, single-use refresh tokens with theft detection, origin checks, throttled sign-in | `test_session_lifecycle` |
| Privilege escalation | Role permissions; API keys cannot approve or administer; developers cannot detach policies | `test_roles` |
| Approval replay or tampering | Keyed binding, single conditional update, expiry | `test_approvals.py` |
| Resource exhaustion | Per-agent limits, budgets, timeouts, size limits, bounded patterns | `test_gateway.py` |
| Audit manipulation | Hash chain, append-only grants, retention floor | `test_audit_chain_detects_tampering` |
| Malicious upstream tools | Explicit allowlist; descriptions are labelled and ignored; output inspected; non-text dropped | `test_clients.py` |
| A dependency fails | Every enforcement dependency fails closed | `test_failure_*`, outage run in [benchmarks](benchmarks.md) |

## Residual risks

- **Injection detection misses attacks.** The held-out miss rate and weak spots are in [benchmarks.md](benchmarks.md). Rely on grants and policies to limit damage; treat detection as an extra signal.
- **Agents can under-report.** Provenance and token counts come from the agent. An agent that omits `untrusted_content` loses the taint check, although output inspection still applies.
- **External tools are honour-based.** For tools in the agent's process, AgentGuard decides and the SDK or proxy enforces. An agent with its own credentials for the same system can go around it. Give credentials to the gateway or proxy, not to the agent.
- **Very long text is sampled.** Rules read everything. The classifier reads at most 16 windows of 256 tokens, always including both ends.
- **Sign-up reveals registered emails.** A duplicate address gets a conflict answer. Attempts are throttled; turn registration off on private servers.
- **Shared sign-in throttling behind the dashboard.** The gateway sees the dashboard's address, so the per-address limit is shared by all its users. The per-account limit still applies.
- **The dashboard allows inline scripts,** which Next.js needs without per-request nonces. React escapes all displayed content.
- **Handlers share the gateway process.** They are few and bounded, but not sandboxed. There is no code execution.
