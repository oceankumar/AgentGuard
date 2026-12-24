# Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `ModuleNotFoundError: agentguard_…` on macOS | Python skips `.pth` files that macOS has marked hidden, which happens inside dot-directories. Use the `venv/` folder that `make sync` creates, not `.venv/` |
| Every request is blocked with "policy engine is unavailable" | OPA is down. Check `docker compose ps opa` and `/api/v1/health/ready` |
| 503 `limits_unavailable` | Redis is unreachable, or its password differs from `.env` |
| 403 `bad_origin` when signing in | The browser's address is missing from `AGENTGUARD_ALLOWED_ORIGINS` |
| `semantic_classifier: false` in the readiness answer | Run `make models` and restart the gateway |
| "the request, tool or policies changed after approval" | Arguments, tool definition, policies or mode differ from what was approved. Submit a new request |
| An ordinary request is flagged as injection | Open it to see which layer reported it. Adjust the threshold in Settings, and please report the text if you can share it |
| 429 for an agent | It reached its requests-per-minute limit; raise it on the agent |
| Benchmark stays queued | The worker is not running: `make worker` |
| Password authentication failed after deleting `.env` | The database volume still has the old passwords. Restore `.env`, or reset local data with `docker compose down -v`, which deletes it |
