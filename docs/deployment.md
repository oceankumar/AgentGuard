# Deployment

## Everything on one machine

```bash
make up
```

This generates `.env`, builds the images, applies migrations and starts the stack. The dashboard is on port 3000 and the gateway on port 8000, both bound to localhost. `docker compose --profile monitoring up -d` adds Prometheus (59090) and Grafana (53000).

## Production checklist

- [ ] `AGENTGUARD_ENV=production`. Cookies become HTTPS-only, interactive API docs are off, and origins must use `https`.
- [ ] `AGENTGUARD_SECRET_KEY` from a secret manager. Rotating it voids pending approvals and makes existing reversible tokens unreadable.
- [ ] `AGENTGUARD_ALLOWED_ORIGINS` set to the dashboard's exact address.
- [ ] `AGENTGUARD_ALLOW_REGISTRATION=false` once your accounts exist.
- [ ] TLS in front of the dashboard and gateway. Postgres, Redis and OPA stay on a private network: OPA has no authentication of its own.
- [ ] Two database roles, as in [postgres-init.sh](../infrastructure/docker/postgres-init.sh): the owner runs migrations, `agentguard_app` runs the application. With a single role, the audit table is protected only by its trigger.
- [ ] `audit_anchor` log lines shipped to separate storage.
- [ ] Backups tested; see below.

| Part | Suitable host |
|---|---|
| Dashboard | Any Node or container host; set `GATEWAY_URL` |
| Gateway | Containers. Not serverless functions: it streams events and keeps a model in memory |
| Worker | One long-running container. A second one is safe |
| OPA | Next to the gateway, privately, with decision logs off, because its inputs contain arguments |

**Sizing.** Plan for about 200 MB of memory per gateway process. For exact Prometheus totals, run one process per container and scale containers. See [benchmarks.md](benchmarks.md) for measured throughput.

**Proxies.** Turn off response buffering for `/api/v1/events/stream`. Set `AGENTGUARD_TRUST_PROXY=true` only behind a proxy that sets `X-Forwarded-For` itself.

## Backup and restore

```bash
docker compose exec -T postgres pg_dump -U agentguard -Fc agentguard > agentguard.dump
```

```bash
docker compose exec -T postgres pg_restore -U agentguard -d agentguard --clean --if-exists < agentguard.dump
```

After a restore, run *Verify chain* and compare the head with your latest anchor: that shows whether newer events are missing. Redis holds only counters, the live-event buffer and queued jobs. Losing it resets rate-limit windows.

## Upgrades

Back up, apply migrations with the owner role (`make migrate`), then replace the containers. Policies are re-validated on activation.

## Observability

- **Logs** are JSON on standard output, with correlation and trace ids. Exceptions are logged by type and location only, because messages can contain data.
- **Metrics** at `/api/v1/metrics` need `AGENTGUARD_METRICS_TOKEN`. Labels are fixed sets, never tenant data. [Alert rules](../infrastructure/monitoring/alerts.yml) and a Grafana dashboard are included.
- **Traces** go to `AGENTGUARD_OTLP_ENDPOINT`, with one span per pipeline stage. Incoming `traceparent` headers are honoured.
