SHELL := /bin/bash
UV := .tools/bin/uv
# Not ".venv": recent macOS flags files under dot-directories as hidden, and Python then skips their
# .pth files, which silently breaks editable installs.
export UV_PROJECT_ENVIRONMENT := $(CURDIR)/venv
PY := venv/bin/python
WITH_ENV := set -a && . ./.env && set +a &&
PYTHON ?= $(shell command -v python3.13 || command -v python3.12)

.DEFAULT_GOAL := help
.PHONY: help env sync models setup infra migrate dev gateway worker dashboard seed test test-unit test-integration test-rego test-e2e lint format typecheck types benchmark benchmark-load datasets coverage examples audit-deps up down

help: ## List the available commands
	@grep -hE '^[a-z0-9-]+:.*##' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

env: ## Create .env with random secrets
	@python3 scripts/make_env.py

$(UV):
	@test -n "$(PYTHON)" || { echo "Python 3.12 or 3.13 is required"; exit 1; }
	$(PYTHON) -m venv .tools && .tools/bin/pip install -q uv

sync: $(UV) ## Install locked Python and Node dependencies
	UV_PYTHON=$(PYTHON) $(UV) sync --locked
	npm ci --no-fund --no-audit

models: ## Fetch the pinned embedding model (90 MB)
	venv/bin/agentguard-bench models

setup: env sync models infra migrate ## Prepare everything for local development

infra: ## Start Postgres, Redis and OPA
	docker compose up -d --wait postgres redis && docker compose up -d opa

migrate: ## Apply database migrations
	@$(WITH_ENV) venv/bin/alembic -c apps/gateway/alembic.ini upgrade head

gateway: ## Run the gateway on :8000
	@$(WITH_ENV) venv/bin/uvicorn agentguard_gateway.main:app --port 8000 --workers $${GATEWAY_WORKERS:-1} --no-server-header

worker: ## Run the background worker
	@$(WITH_ENV) $(PY) -m agentguard_worker

dashboard: ## Run the dashboard on :3000
	npm run dev -w apps/dashboard

dev: infra migrate ## Run gateway, worker and dashboard together
	@trap 'kill 0' INT TERM EXIT; $(MAKE) gateway & $(MAKE) worker & $(MAKE) dashboard & wait

seed: ## Fill the demo workspace (needs a running gateway)
	@$(WITH_ENV) $(PY) scripts/seed_demo.py

test: test-unit test-rego test-integration ## Run unit, policy, integration and SDK tests
	npm test --workspaces --if-present

test-unit:
	venv/bin/pytest tests/unit -q -n 4

test-integration: ## Needs `make infra`
	venv/bin/pytest tests/integration tests/security -q -n 4

test-rego: ## Run the policy engine's own tests
	docker run --rm -v "$(CURDIR)/security/rego:/r:ro" openpolicyagent/opa:1.23.3-static test /r

test-e2e: ## Browser tests (needs a running stack)
	@$(WITH_ENV) npm run e2e -w apps/dashboard

lint: ## Lint and check formatting
	venv/bin/ruff check . && venv/bin/ruff format --check .
	npm run lint --workspaces --if-present

typecheck: ## mypy and tsc in strict mode
	venv/bin/mypy
	npm run build -w packages/sdk-typescript
	npm run typecheck --workspaces --if-present

format:
	venv/bin/ruff check --fix . ; venv/bin/ruff format .

types: ## Regenerate TypeScript types from the OpenAPI schema
	@$(WITH_ENV) $(PY) scripts/export_openapi.py && npm run generate -w packages/shared-types

datasets: ## Fetch and build the evaluation corpora
	venv/bin/agentguard-bench datasets

benchmark: datasets ## Reproduce the detection and policy benchmarks
	venv/bin/agentguard-bench injection
	venv/bin/agentguard-bench sensitive
	@$(WITH_ENV) venv/bin/agentguard-bench authorization

benchmark-load: ## Load-test the stack on :8000 (GATEWAY_WORKERS=4 make up)
	@$(WITH_ENV) AGENTGUARD_BENCH_OUTAGE=1 venv/bin/agentguard-bench load --requests 2000 --soak 75000

coverage: ## Measure test coverage into benchmarks/reports/coverage.json
	venv/bin/pytest tests -q -n 4 --cov --cov-report=json:var/coverage.json
	$(PY) scripts/summarise_coverage.py

examples: ## Run every example against a seeded gateway on :8000
	npm run build -w packages/sdk-typescript
	@for f in basic-agent/agent langgraph-agent/agent protected-rag/rag mcp-agent/client; do echo "== $$f"; $(PY) examples/$$f.py 2>/dev/null || exit 1; done
	@echo "== typescript-agent"; npm start -s -w examples/typescript-agent

audit-deps: ## Report known vulnerabilities in dependencies
	$(UV) export --locked --no-emit-workspace --no-hashes -q | venv/bin/pip-audit --disable-pip --no-deps -r /dev/stdin
	npm audit --audit-level=high

up: env ## Run the whole stack in containers
	docker compose --profile app up --build -d --wait

down: ## Stop containers, keeping data
	docker compose --profile app --profile monitoring down
