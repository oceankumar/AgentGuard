# 6. The audit chain is written by a database function

**Status:** accepted, 2026-12-24

**Context.** A hash chain needs a strict order per workspace. Building it in the application takes several round trips under a lock, and needs write access to the table.

**Decision.** `append_audit` locks the workspace's head, computes the hash, inserts the event and moves the head in one call. It runs with its owner's rights. The runtime role can call it, but has no insert, update or delete rights on the table. A trigger refuses updates and deletes by the owner too. Pruning goes through a function that never touches the last 30 days.

**Consequences.** Each decision commits with its audit event, or not at all. Writes within one workspace take turns, which bounds its throughput; measured values are in [benchmarks.md](../benchmarks.md). To keep that turn short, the request path commits without waiting for the disk, releases the lock, and then waits for the flush before any tool runs or any answer is sent. Workspaces do not block each other. This is tamper evidence, not immutability: see [audit-log.md](../audit-log.md).
