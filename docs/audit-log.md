# Audit log

Each workspace has its own chain. An event's hash covers the previous hash, its sequence number and its canonical JSON body:

```text
hash = sha256(previous_hash | sequence | body)
```

**Tamper-evident, not immutable.** Changing, removing or reordering an event breaks verification. Someone who can rewrite the entire table can also recompute the chain, so compare the head with a copy kept elsewhere. The worker logs each head hourly with a signature made with the server key. Ship those log lines (`audit_anchor`) to storage the database administrators cannot change.

**Who can write.** The runtime role can only call the audit functions. It cannot insert, update or delete rows. Request events commit together with their decision, then join the chain before the tool runs ([ADR 6](adr/0006-audit-chain-in-the-database.md)). A trigger stops the table's owner from doing so by accident.

**Verify.** Use *Audit Logs → Verify chain*, or:

```bash
curl -H "Cookie: ag_access=…" http://localhost:8000/api/v1/audit/verify
```

To verify an export offline, recompute the formula above over the `prev_hash`, `seq` and `body` fields of the JSON export.

**Retention** removes the oldest events and records the hash where the chain now starts. The database refuses to prune the last 30 days, whatever the caller asks for.

**Not recorded:** raw arguments, outputs or secrets. Events name the tool, decision, reasons, rules, versions and latency.
