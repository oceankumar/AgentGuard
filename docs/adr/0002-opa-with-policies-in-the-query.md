# 2. OPA, with policies sent in the query

**Status:** accepted, 2026-12-24

**Context.** Policies must be deterministic, versioned, simulated before activation and isolated per tenant. Loading tenant policies into OPA as bundles means synchronisation, and a window in which a revoked rule still applies.

**Decision.** One static Rego module interprets policy documents. The gateway sends the relevant documents with each query. Authors write YAML, validated by a strict schema before it can be saved.

**Precedence.** The strictest matching rule wins, whatever its order: block, then require approval, redact, allow. A rule that cannot be evaluated blocks. If OPA is unreachable, times out or answers with an unexpected shape, the request is blocked.

**Consequences.** Activation takes effect on the next request. OPA holds no tenant data. Query size grows with the number of rules assigned to an agent, which is capped at 200 rules per policy. Writing the module's tests exposed a real hazard: an undefined reference inside `not` is hoisted out and silently skips the rule, so such checks go through helper rules.
