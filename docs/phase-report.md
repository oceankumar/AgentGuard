# Phase completion report

What was built against the specification, phase by phase. Test commands: `make test`, `make test-e2e`, `make lint`, `make typecheck`.

| Phase | Acceptance criterion | Evidence |
|---|---|---|
| 0 Foundation | Repository, decisions, threat model, CI | [ADRs](adr), [threat model](threat-model.md), [ci.yml](../.github/workflows/ci.yml) |
| 1 Gateway and authentication | A registered agent can authenticate and submit a validated request | `test_allowed_call_executes`, `test_roles`, `test_session_lifecycle` |
| 2 Policies | Unauthorised requests are blocked before the tool runs | `test_policy_block_has_no_side_effect`, 14 Rego tests, 5,000 random policies |
| 3 Detection | Measurable results on documented data | [benchmarks](benchmarks.md) |
| 4 Approval and execution | Nothing that needs approval runs before a valid approval | `test_approvals.py` |
| 5 Dashboard | Core screens use the real backend | `workflow.spec.ts`, `screens.spec.ts` |
| 6 SDKs and MCP | Agents work without the dashboard | `test_clients.py`, five [examples](../examples) |
| 7 Benchmarks | Reproducible, with raw artefacts | [reports](../benchmarks/reports) |
| 8 Release preparation | Deployment files and documentation | [deployment](deployment.md) |

## Choices that differ from the specification

- **Presidio** was replaced by validated patterns ([ADR 4](adr/0004-in-house-sensitive-data-detection.md)). Names and addresses are not detected.
- **PyTorch and Transformers** are not needed: ONNX Runtime does the same job at run time ([ADR 3](adr/0003-onnx-embeddings-with-a-small-head.md)).
- **Load tests** use a small harness of our own instead of Locust or k6, so gateway time and tool time can be separated.
- **Execution stages** are stored as one document per request.
- **Test infrastructure** comes from Docker Compose rather than Testcontainers.

## Not done

- A demo recording.
- Publishing packages, deploying publicly, or creating a repository on GitHub. These need the owner's approval, and CI has therefore never run on GitHub.
- The LLM judge is tested against a stand-in, not a real model, and was not benchmarked.
- The goals for recall, false positives and overhead at 100 agents: see [benchmarks](benchmarks.md) for what was reached.

## Backlog, in order

1. Batched audit appends for higher throughput per workspace
2. More training data for short injections and for harmless text with trigger words, evaluated on a **new** held-out split
3. Row-level security in Postgres
4. Per-request script nonces in the dashboard
5. MCP resources and prompts in the proxy
