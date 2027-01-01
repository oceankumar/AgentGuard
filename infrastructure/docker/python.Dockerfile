# Gateway, worker and migrations share one image; the command selects the role.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build
RUN pip install --no-cache-dir uv==0.14.0
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv
COPY pyproject.toml uv.lock ./
COPY security/pyproject.toml security/
COPY apps/gateway/pyproject.toml apps/gateway/
COPY apps/worker/pyproject.toml apps/worker/
COPY packages/sdk-python/pyproject.toml packages/sdk-python/
COPY packages/mcp-proxy/pyproject.toml packages/mcp-proxy/
COPY benchmarks/pyproject.toml benchmarks/
RUN uv sync --locked --no-default-groups --no-install-workspace
COPY security security
COPY apps/gateway apps/gateway
COPY apps/worker apps/worker
COPY packages packages
COPY benchmarks benchmarks
RUN uv sync --locked --no-default-groups --no-editable
# Pinned revision, verified by checksum.
RUN AGENTGUARD_MODEL_DIR=/app/security/models /opt/venv/bin/agentguard-bench models

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
RUN useradd --system --uid 10001 --no-create-home agentguard
WORKDIR /app
COPY --from=build /opt/venv /opt/venv
COPY --from=build /app/security/models /app/security/models
COPY --from=build /app/apps/gateway/alembic.ini /app/apps/gateway/alembic.ini
COPY --from=build /app/apps/gateway/migrations /app/apps/gateway/migrations
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 AGENTGUARD_MODEL_DIR=/app/security/models
USER 10001
EXPOSE 8000
CMD ["uvicorn", "agentguard_gateway.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
