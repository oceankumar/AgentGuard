# Changelog

Follows [Keep a Changelog](https://keepachangelog.com) and semantic versioning.

## 1.0.0 (unreleased)

First version.

- Gateway: per-agent tool grants, schema checks, budgets, policies, detection, risk scoring, approvals, execution with timeouts, output inspection, idempotency
- Policies: YAML documents on Open Policy Agent, with versions, simulation, activation and rollback
- Detection: injection rules, local classifier, provenance checks and an optional LLM judge; validated patterns for sensitive data
- Governance: roles, workspaces, hash-chained audit log, incidents, retention
- Dashboard with live monitoring, traces, policy editor, approval queue, playground and benchmarks
- Python and TypeScript SDKs, MCP proxy, five examples
- Reproducible evaluation and load tests

Known limitations are listed in [docs/threat-model.md](docs/threat-model.md) and [docs/benchmarks.md](docs/benchmarks.md).
