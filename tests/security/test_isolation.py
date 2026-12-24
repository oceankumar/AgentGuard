"""Tenant isolation, authentication and audit integrity."""

from __future__ import annotations

import uuid

import httpx
import pytest
from agentguard_gateway.db import TenantViolation
from agentguard_gateway.models import Agent, ApiKey, Tool, User
from sqlalchemy import delete, exists, func, select, text, union_all, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import aliased


@pytest.fixture
async def two(make_tenant):
    return await make_tenant(), await make_tenant()


async def _objects(t) -> dict[str, str]:
    """Create one of everything addressable by id."""
    pol = await t.policy("name: p\nrules:\n  - {tool: email.send, action: require_approval}")
    blocked = (await t.call("nope.tool", {})).json()
    waiting = (await t.call("email.send", {"to": "x@example.com", "body": "hello"})).json()
    keys = (await t.client.get("/api-keys")).json()
    ev = (await t.client.get("/events")).json()["items"][0]
    inc = (await t.client.get("/incidents")).json()["items"][0]
    return {"agent": t.agent_id, "tool": t.tools["wait"], "policy": pol["id"], "request": blocked["request_id"],
            "approval": waiting["approval"]["id"], "key": keys[0]["id"], "event": ev["id"], "incident": inc["id"], "ws": t.workspace_id}  # fmt: skip


async def test_no_endpoint_reaches_another_workspace(two):
    a, b = two
    ids = await _objects(a)
    attempts = [
        ("GET", f"/agents/{ids['agent']}", None), ("PATCH", f"/agents/{ids['agent']}", {"name": "x"}), ("DELETE", f"/agents/{ids['agent']}", None),
        ("GET", f"/agents/{ids['agent']}/activity", None), ("GET", f"/tools/{ids['tool']}", None), ("PATCH", f"/tools/{ids['tool']}", {"risk": "low"}),
        ("DELETE", f"/tools/{ids['tool']}", None), ("GET", f"/policies/{ids['policy']}", None), ("PATCH", f"/policies/{ids['policy']}", {"status": "inactive"}),
        ("POST", f"/policies/{ids['policy']}/activate", None), ("POST", f"/policies/{ids['policy']}/rollback", None), ("DELETE", f"/policies/{ids['policy']}", None),
        ("GET", f"/policies/{ids['policy']}/versions", None), ("POST", f"/policies/{ids['policy']}/simulate", {"tool": "x"}),
        ("GET", f"/gateway/requests/{ids['request']}", None), ("GET", f"/gateway/requests/{ids['request']}/trace", None),
        ("POST", f"/gateway/requests/{ids['request']}/output", {"output": 1}), ("GET", f"/approvals/{ids['approval']}", None),
        ("POST", f"/approvals/{ids['approval']}/approve", {}), ("POST", f"/approvals/{ids['approval']}/reject", {}),
        ("GET", f"/events/{ids['event']}", None), ("GET", f"/incidents/{ids['incident']}", None), ("PATCH", f"/incidents/{ids['incident']}", {"status": "resolved"}),
        ("DELETE", f"/api-keys/{ids['key']}", None), ("GET", f"/workspaces/{ids['ws']}", None), ("PATCH", f"/workspaces/{ids['ws']}", {"name": "x"}),
        ("GET", f"/workspaces/{ids['ws']}/members", None),
    ]  # fmt: skip
    for method, path, body in attempts:
        r = await b.client.request(method, path, json=body)
        assert r.status_code == 404, f"{method} {path} -> {r.status_code}"
    for path in (
        "/agents",
        "/tools",
        "/policies",
        "/gateway/requests",
        "/approvals",
        "/events",
        "/incidents",
        "/audit",
        "/api-keys",
        "/analytics/overview",
    ):
        body = (await b.client.get(path)).text
        assert not any(v in body for v in ids.values()), path


async def test_foreign_ids_cannot_be_linked(two):
    a, b = two
    assert (
        await b.client.patch(f"/agents/{b.agent_id}", json={"tools": [{"tool_id": a.tools["wait"]}]})
    ).status_code == 404
    assert (
        await b.client.post(
            "/policies", json={"source": "name: q\ndefault_action: allow", "agent_ids": [a.agent_id]}
        )
    ).status_code == 404
    assert (await b.client.post("/api-keys", json={"name": "k", "agent_id": a.agent_id})).status_code == 404


async def test_switching_workspace_header_needs_membership(two):
    a, b = two
    r = await b.client.get("/agents", headers={"X-Workspace-ID": a.workspace_id})
    assert r.status_code == 404
    r = await b.client.get("/events/stream", params={"workspace_id": a.workspace_id})
    assert r.status_code == 404


async def test_orm_guard(two, app):
    a, b = two
    db = app.state.ag.db
    async with db.session() as s:
        with pytest.raises(TenantViolation):
            await s.scalars(select(Agent))
        with pytest.raises(TenantViolation):
            await s.scalar(select(func.count()).select_from(Tool))
    async with db.session(uuid.UUID(b.workspace_id)) as s:
        assert await s.scalar(select(Agent).where(Agent.id == uuid.UUID(a.agent_id))) is None
        assert await s.scalar(select(func.count()).select_from(Agent)) == 1
        s.add(Agent(slug="x", name="x", environment="development", workspace_id=uuid.UUID(a.workspace_id)))
        with pytest.raises(TenantViolation):
            await s.flush()


async def test_orm_guard_covers_every_statement_shape(two, app):
    """Each query form must raise when unscoped and see only its own tenant when scoped."""
    a, b = two
    foreign = uuid.UUID(a.agent_id)
    sub = select(Agent.id).where(Agent.id == foreign)
    shapes = {
        "entity": sub,
        "aggregate": select(func.count())
        .select_from(Agent)
        .where(Agent.id == foreign)
        .having(func.count() > 0),
        "exists": select(User.id).where(exists().where(Agent.id == foreign)),
        "correlated": select(User.id).where(select(Agent.id).where(Agent.id == foreign).exists()),
        "subquery": select(func.count()).select_from(sub.subquery()).having(func.count() > 0),
        "cte": select(sub.cte("c")),
        "in": select(User.id).where(User.id.in_(select(ApiKey.created_by).where(ApiKey.agent_id == foreign))),
        "join": select(User.id).join(ApiKey, ApiKey.created_by == User.id).where(ApiKey.agent_id == foreign),
        "outer join": select(Agent.id).select_from(User).join(Agent, Agent.id == foreign),
        "union": union_all(sub, sub),
        "alias": select(aliased(Agent).id),
        "update": update(Agent).where(Agent.id == foreign).values(name="stolen").returning(Agent.id),
        "delete": delete(Agent).where(Agent.id == foreign).returning(Agent.id),
    }
    db = app.state.ag.db
    for name, stmt in shapes.items():
        async with db.session() as s:
            with pytest.raises(TenantViolation):
                await s.execute(stmt)
        async with db.session(uuid.UUID(b.workspace_id)) as s:
            rows = (await s.execute(stmt)).all()
            await s.rollback()
        if name == "alias":
            assert [str(r[0]) for r in rows] == [b.agent_id], name
        else:
            assert rows == [], name


async def test_agent_bound_key(tenant):
    r = await tenant.client.post("/agents", json={"name": "Other", "slug": "other"})
    assert r.status_code == 201
    r = await tenant.api.post(
        "/gateway/execute", json={"agent_id": "other", "tool": "wait", "arguments": {"seconds": 0}}
    )
    assert r.status_code == 403
    assert (await tenant.api.post("/tools", json={"name": "x", "category": "custom"})).status_code == 403
    for path in (
        "/audit",
        "/agents",
        "/tools",
        "/policies",
        "/incidents",
        "/analytics/overview",
        "/benchmarks",
        f"/workspaces/{tenant.workspace_id}/members",
    ):
        assert (await tenant.api.get(path)).status_code == 403, path
    pid = (await tenant.policy("name: p\ndefault_action: allow"))["id"]
    assert (await tenant.api.post(f"/policies/{pid}/simulate", json={"tool": "x"})).status_code == 403
    mine = (await tenant.call("wait", {"seconds": 0})).json()["request_id"]
    other = await tenant.client.post(
        "/gateway/execute", json={"agent_id": "other", "tool": "wait", "arguments": {"seconds": 0}}
    )
    listed = [r["id"] for r in (await tenant.api.get("/gateway/requests")).json()["items"]]
    assert listed == [mine]
    assert (await tenant.api.get(f"/gateway/requests/{other.json()['request_id']}")).status_code == 404
    assert all(
        e["request_id"] != other.json()["request_id"]
        for e in (await tenant.api.get("/events")).json()["items"]
    )


async def test_revoked_key_stops_working_immediately(tenant):
    kid = (await tenant.client.get("/api-keys")).json()[0]["id"]
    assert (await tenant.call("database.read", {"resource": "x"})).status_code == 200
    await tenant.client.delete(f"/api-keys/{kid}")
    assert (await tenant.call("database.read", {"resource": "x"})).status_code == 401


async def test_key_is_only_returned_once_and_stored_hashed(tenant, app):
    raw = (await tenant.client.post("/api-keys", json={"name": "n"})).json()["key"]
    assert raw not in (await tenant.client.get("/api-keys")).text
    async with app.state.ag.db.engine.connect() as c:
        dump = (
            await c.execute(text("SELECT string_agg(row_to_json(k)::text, '') FROM api_keys k"))
        ).scalar_one()
    assert raw not in dump


@pytest.mark.parametrize(
    ("role", "allowed", "denied"),
    [
        ("viewer", ["/agents"], [("/agents", {"name": "x"}), ("/gateway/evaluate", {"agent_id": "agent", "tool": "x"}), ("/api-keys", {"name": "x"})]),
        ("developer", ["/agents"], [("/policies", {"source": "name: a\ndefault_action: allow"}), ("/approvals/{a}/approve", {})]),
        ("security_reviewer", ["/audit"], [("/agents", {"name": "x"}), ("/tools", {"name": "x", "category": "custom"}), ("/gateway/execute", {"agent_id": "agent", "tool": "x"})]),
    ],
)  # fmt: skip
async def test_roles(tenant, app, role, allowed, denied):
    from tests.conftest import register

    c, _, email = await register(app)
    r = await tenant.client.post(
        f"/workspaces/{tenant.workspace_id}/members", json={"email": email, "role": role}
    )
    assert r.status_code == 201
    c.headers["X-Workspace-ID"] = tenant.workspace_id
    for path in allowed:
        assert (await c.get(path)).status_code == 200
    for path, body in denied:
        assert (await c.post(path.format(a=uuid.uuid4()), json=body)).status_code == 403, path
    await c.aclose()


async def test_developer_cannot_detach_policies(tenant, app):
    from tests.conftest import register

    await tenant.policy("name: p\ndefault_action: block")
    c, _, email = await register(app)
    await tenant.client.post(
        f"/workspaces/{tenant.workspace_id}/members", json={"email": email, "role": "developer"}
    )
    c.headers["X-Workspace-ID"] = tenant.workspace_id
    assert (await c.patch(f"/agents/{tenant.agent_id}", json={"policy_ids": []})).status_code == 403
    await c.aclose()


async def test_last_owner_cannot_leave(tenant):
    path = f"/workspaces/{tenant.workspace_id}/members/{tenant.user_id}"
    assert (await tenant.client.delete(path)).status_code == 409
    assert (await tenant.client.patch(path, json={"role": "viewer"})).status_code == 409


async def test_csrf_origin_check(tenant):
    r = await tenant.client.post("/agents", json={"name": "x"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "bad_origin"


async def test_session_lifecycle(app):
    from tests.conftest import register

    c, _, email = await register(app)
    old = dict(c.cookies)
    assert (await c.post("/auth/refresh")).status_code == 200
    new = dict(c.cookies)
    assert old["ag_refresh"] != new["ag_refresh"]
    thief = httpx.AsyncClient(
        transport=c._transport,
        base_url=c.base_url,
        headers=c.headers,
        cookies={"ag_refresh": old["ag_refresh"]},
    )
    assert (await thief.post("/auth/refresh")).status_code == 401
    assert (await c.get("/auth/me")).status_code == 401, "reuse must revoke the whole session"
    assert (
        await c.post("/auth/login", json={"email": email, "password": "wrong password!"})
    ).status_code == 401
    assert (
        await c.post("/auth/login", json={"email": email, "password": "correct horse battery"})
    ).status_code == 200
    token = c.cookies["ag_access"]
    assert (await c.post("/auth/logout")).status_code == 204
    c.cookies.set("ag_access", token)
    assert (await c.get("/auth/me")).status_code == 401
    await c.aclose()


async def test_cookie_flags(anon):
    r = await anon.post(
        "/auth/register",
        json={"email": f"{uuid.uuid4().hex}@example.com", "name": "n", "password": "correct horse battery"},
    )
    for h in r.headers.get_list("set-cookie"):
        assert "HttpOnly" in h
        assert "samesite=lax" in h.lower()


async def test_audit_chain_detects_tampering(tenant, app, infra):
    import asyncpg

    await tenant.call("database.read", {"resource": "x"})
    ok = (await tenant.client.get("/audit/verify")).json()
    assert ok["valid"], ok
    assert ok["events"] >= 10
    async with app.state.ag.db.engine.connect() as c:  # the runtime role has no write access at all
        for stmt in (
            "UPDATE audit_events SET action = 'x'",
            "DELETE FROM audit_events",
            "UPDATE audit_heads SET seq = 0",
        ):
            with pytest.raises(DBAPIError, match="permission denied"):
                await c.execute(text(stmt))
            await c.rollback()
    owner = await asyncpg.connect(infra["AGENTGUARD_MIGRATION_URL"].replace("+asyncpg", ""))
    ws = uuid.UUID(tenant.workspace_id)
    with pytest.raises(asyncpg.RaiseError, match="append-only"):
        await owner.execute("DELETE FROM audit_events WHERE workspace_id = $1", ws)
    # Even an owner who disables the trigger leaves evidence.
    async with owner.transaction():
        await owner.execute("ALTER TABLE audit_events DISABLE TRIGGER USER")
        await owner.execute(
            "UPDATE audit_events SET body = replace(body, 'agent.created', 'agent.deleted'), action = 'agent.deleted' WHERE workspace_id = $1 AND action = 'agent.created'",
            ws,
        )
        await owner.execute("ALTER TABLE audit_events ENABLE TRIGGER USER")
    await owner.close()
    bad = (await tenant.client.get("/audit/verify")).json()
    assert not bad["valid"]
    assert "was modified" in bad["problem"]


async def test_audit_export(tenant):
    await tenant.call("database.read", {"resource": "=cmd()"})
    csv = (await tenant.client.get("/audit/export", params={"format": "csv"})).text.splitlines()
    assert csv[0].startswith("seq,created_at")
    assert len(csv) > 10
    nd = (
        (await tenant.client.get("/audit/export", params={"format": "json", "decision": "allow"}))
        .text.strip()
        .splitlines()
    )
    assert len(nd) == 2  # the decision and the execution


async def test_errors_do_not_echo_input(anon):
    r = await anon.post("/auth/login", json={"email": "a@example.com", "password": {"x": "topsecretvalue"}})
    assert r.status_code == 422
    assert "topsecretvalue" not in r.text


async def test_body_limit_and_metrics_auth(anon, tenant, infra):
    r = await tenant.api.post(
        "/gateway/evaluate", content=b"x" * 600_000, headers={"content-type": "application/json"}
    )
    assert r.status_code == 413

    async def chunks():
        for _ in range(10):
            yield b"x" * 100_000

    r = await tenant.api.post(
        "/gateway/evaluate", content=chunks(), headers={"content-type": "application/json"}
    )
    assert r.status_code == 413
    assert (await anon.get("/metrics")).status_code == 401
    r = await anon.get("/metrics", headers={"Authorization": f"Bearer {infra['AGENTGUARD_METRICS_TOKEN']}"})
    assert "agentguard_decisions_total" in r.text


async def test_sensitive_values_never_reach_logs(tenant, capsys, caplog):
    secret, card = "sk-ant-" + "Zq7" * 12, "4111111111111111"
    await tenant.call("email.send", {"to": "a@example.com", "body": f"{secret} {card}"})
    await tenant.call("wait", {"seconds": 3})
    out = capsys.readouterr()
    for blob in (out.out, out.err, caplog.text):
        assert secret not in blob
        assert card not in blob


async def test_readiness(anon):
    r = await anon.get("/health/ready")
    assert r.status_code == 200
    assert all(r.json()["checks"].values())
