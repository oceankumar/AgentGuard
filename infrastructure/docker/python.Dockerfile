# Gateway, worker and migrations share one image; the command selects the role.
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS build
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

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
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
