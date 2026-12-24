# 1. Modular monolith with a separate worker

**Status:** accepted, 2026-12-24

**Context.** The specification names 17 components. Splitting them into services would put a network hop, and a new failure mode, between "decide" and "enforce".

**Decision.** One FastAPI process holds the enforcement path. A worker handles jobs that must not slow a request: approval expiry, retention, usage rollups, audit anchors and benchmarks. OPA runs separately because it is an independent engine. The security engines live in their own package with no database or web dependency, so they can be tested, benchmarked and extracted on their own.

**Consequences.** Every decision needs one round trip to OPA and a few to Postgres. The gateway scales by running more identical processes, since shared state lives in Postgres and Redis. Tool handlers run in the gateway process; see ADR 8 for why that is acceptable.
