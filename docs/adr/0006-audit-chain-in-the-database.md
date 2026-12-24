# 6. The audit chain is written by database functions, in batches

**Status:** accepted, 2026-12-24. Revised the same day after load tests.

**Context.** A hash chain needs a strict order per workspace. Building it in the application takes several round trips under a lock, and needs write access to the table.

**Decision.** Only database functions write the chain, with their owner's rights. The runtime role can call them, and has no insert, update or delete rights on the tables. A trigger refuses updates and deletes by the owner too. Pruning goes through a function that never touches the last 30 days.

Requests take two steps:

1. The audit event goes into an outbox **in the same transaction** as the decision it describes. This needs no shared lock.
2. Before any tool runs or any answer is sent, `seal_audit` moves all waiting events into the chain. Requests that arrive while one batch is being sealed share the next.

**What was tried first.** Each request appended to the chain inside its own transaction, and held the workspace's lock through its disk flush. At 100 concurrent agents, requests spent most of their time waiting for that lock. Shortening the critical section helped the median but not the queue. Batching removed it.

**Consequences.** A decision and its event still commit together or not at all, and nothing runs before its event is sealed. If sealing fails, the request fails and the tool does not run. If a gateway stops between the two steps, the worker seals what it left within a minute; the outbox cannot be read or changed by the runtime role. Workspaces do not block each other. This is tamper evidence, not immutability: see [audit-log.md](../audit-log.md).
