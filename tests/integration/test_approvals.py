from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import update

ARGS = {"resource": "orders", "record": {"sku": "A1"}}
POLICY = "name: writes\nrules:\n  - {tool: database.write, action: require_approval}"


@pytest.fixture
async def pending(tenant):
    p = await tenant.policy(POLICY)
    body = (await tenant.call("database.write", ARGS)).json()
    assert body["decision"] == "require_approval"
    assert await tenant.rows("table:orders") == []
    tenant.policy_id = p["id"]
    return tenant, body["approval"]["id"]


async def approve(t, aid):
    return await t.client.post(f"/approvals/{aid}/approve", json={"note": "ok"})


async def test_runs_exactly_once_after_approval(pending):
    t, aid = pending
    early = await t.call("database.write", ARGS, approval_id=aid)
    assert early.status_code == 409
    assert (await approve(t, aid)).json()["status"] == "approved"
    rs = await asyncio.gather(*(t.call("database.write", ARGS, approval_id=aid) for _ in range(6)))
    assert sorted(r.status_code for r in rs) == [200, 409, 409, 409, 409, 409]
    assert len(await t.rows("table:orders")) == 1
    replay = await t.call("database.write", ARGS, approval_id=aid)
    assert "already used" in replay.json()["error"]["message"]


@pytest.mark.parametrize("change", ["arguments", "tool", "policy", "mode"])
async def test_any_change_after_approval_is_refused(pending, change):
    t, aid = pending
    await approve(t, aid)
    args, mode = ARGS, "execute"
    if change == "arguments":
        args = {"resource": "orders", "record": {"sku": "A2"}}
    elif change == "tool":
        await t.client.patch(f"/tools/{t.tools['database.write']}", json={"timeout_ms": 900})
    elif change == "policy":
        await t.client.patch(
            f"/policies/{t.policy_id}", json={"source": POLICY + "\n  - {tool: x, action: allow}"}
        )
        await t.client.post(f"/policies/{t.policy_id}/activate")
    else:
        mode = "evaluate"
    r = await t.call("database.write", args, mode=mode, approval_id=aid)
    assert r.status_code == 409
    assert "changed after approval" in r.json()["error"]["message"]
    assert await t.rows("table:orders") == []


async def test_expired_approval_cannot_run(pending, app):
    from agentguard_gateway.models import Approval

    t, aid = pending
    await approve(t, aid)
    async with app.state.ag.db.session(uuid.UUID(t.workspace_id)) as s:
        await s.execute(
            update(Approval)
            .where(Approval.id == uuid.UUID(aid))
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        await s.commit()
    r = await t.call("database.write", ARGS, approval_id=aid)
    assert "expired" in r.json()["error"]["message"]
    assert (await t.client.get(f"/approvals/{aid}")).json()["status"] == "expired"
    assert await t.rows("table:orders") == []


async def test_extending_expiry_in_the_database_breaks_the_binding(pending, app):
    from agentguard_gateway.models import Approval

    t, aid = pending
    await approve(t, aid)
    async with app.state.ag.db.session(uuid.UUID(t.workspace_id)) as s:
        await s.execute(
            update(Approval)
            .where(Approval.id == uuid.UUID(aid))
            .values(expires_at=datetime.now(UTC) + timedelta(days=9))
        )
        await s.commit()
    assert (await t.call("database.write", ARGS, approval_id=aid)).status_code == 409


async def test_rejection_is_final(pending):
    t, aid = pending
    assert (await t.client.post(f"/approvals/{aid}/reject", json={})).json()["status"] == "rejected"
    assert (await approve(t, aid)).status_code == 409
    assert (await t.call("database.write", ARGS, approval_id=aid)).status_code == 409
    assert await t.rows("table:orders") == []


async def test_concurrent_reviewers_get_one_outcome(pending):
    t, aid = pending
    rs = await asyncio.gather(*(approve(t, aid) for _ in range(5)))
    assert sorted(r.status_code for r in rs) == [200, 409, 409, 409, 409]


async def test_agent_key_cannot_approve(pending):
    t, aid = pending
    assert (await t.api.post(f"/approvals/{aid}/approve", json={})).status_code == 403


async def test_clarification_round_trip(pending):
    t, aid = pending
    r = await t.client.post(f"/approvals/{aid}/request-clarification", json={"message": "Why?"})
    assert r.json()["status"] == "clarification_requested"
    r = await t.api.post(f"/approvals/{aid}/clarify", json={"message": "Restock"})
    assert r.json()["status"] == "pending"
    assert [m["message"] for m in r.json()["thread"]] == ["Why?", "Restock"]
    assert (await approve(t, aid)).status_code == 200


async def test_block_beats_approval(pending):
    t, aid = pending
    await approve(t, aid)
    await t.client.patch(f"/agents/{t.agent_id}", json={"status": "suspended"})
    body = (await t.call("database.write", ARGS, approval_id=aid)).json()
    assert body["decision"] == "block"
    assert await t.rows("table:orders") == []


async def test_separate_approver_setting(tenant):
    await tenant.settings(require_separate_approver=True)
    await tenant.policy(POLICY)
    r = await tenant.client.post(
        "/gateway/execute", json={"agent_id": "agent", "tool": "database.write", "arguments": ARGS}
    )
    aid = r.json()["approval"]["id"]
    assert (await approve(tenant, aid)).status_code == 403


async def test_reviewer_sees_redacted_arguments(tenant):
    await tenant.policy("name: mail\nrules:\n  - {tool: email.send, action: require_approval}")
    aid = (await tenant.call("email.send", {"to": "a@example.com", "body": "card 4111111111111111"})).json()[
        "approval"
    ]["id"]
    text = (await tenant.client.get(f"/approvals/{aid}")).text
    assert "4111111111111111" not in text
    assert "[REDACTED:payment_card]" in text
