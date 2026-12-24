# Architecture decision records

| No. | Decision |
|---|---|
| [1](0001-modular-monolith.md) | One gateway process and one worker, not a service per responsibility |
| [2](0002-opa-with-policies-in-the-query.md) | Open Policy Agent decides; policies travel with each query |
| [3](0003-onnx-embeddings-with-a-small-head.md) | ONNX sentence embeddings with a small trained head, no PyTorch at run time |
| [4](0004-in-house-sensitive-data-detection.md) | Validated patterns instead of Presidio |
| [5](0005-approvals-are-bound-not-stored.md) | Approvals bind to a keyed digest; the agent resubmits the request |
| [6](0006-audit-chain-in-the-database.md) | The audit chain is written by a database function |
| [7](0007-tenant-isolation-below-the-query.md) | Tenant scoping happens inside the ORM session |
| [8](0008-no-code-execution.md) | No handler executes code |
