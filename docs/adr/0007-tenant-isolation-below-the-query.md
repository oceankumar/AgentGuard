# 7. Tenant isolation inside the ORM session

**Status:** accepted, 2026-12-24

**Context.** Isolation that depends on each handler adding `WHERE workspace_id = …` fails the first time someone forgets.

**Decision.** A session is bound to one workspace. A hook walks every statement, adds the filter for each tenant-owned table, and raises when no workspace is bound. New rows are stamped with the workspace, and rows of another workspace are refused at flush. Only authentication and worker sweeps may opt out, explicitly.

**Consequences.** Tests cover 13 statement shapes, including joins, subqueries and bulk updates, and call every object endpoint with another tenant's ids. The first version inspected only top-level entities and missed subqueries; the tests caught it. Raw SQL bypasses the hook, so it is limited to the audit functions. Row-level security in Postgres would be a useful second layer and is on the roadmap.
