"""audit outbox, sealed into the chain in batches

Revision ID: 0003
Revises: 0002
"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

ENQUEUE = """
CREATE FUNCTION enqueue_audit(p_workspace uuid, p_id uuid, p_body text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    INSERT INTO audit_outbox (workspace_id, event_id, body) VALUES (p_workspace, p_id, p_body);
$$;
"""

# Rows are read after the lock is taken, so every event committed by then is included.
SEAL = """
CREATE FUNCTION seal_audit(p_workspace uuid) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    v_seq bigint; v_prev varchar(64); v_hash varchar(64); v_done bigint[] := '{}'; r record; b jsonb;
BEGIN
    INSERT INTO audit_heads (workspace_id, seq, hash, pruned_seq, pruned_hash)
    VALUES (p_workspace, 0, repeat('0', 64), 0, repeat('0', 64)) ON CONFLICT DO NOTHING;
    SELECT seq, hash INTO v_seq, v_prev FROM audit_heads WHERE workspace_id = p_workspace FOR UPDATE;
    FOR r IN SELECT id, event_id, body FROM audit_outbox WHERE workspace_id = p_workspace ORDER BY id LIMIT 1000 LOOP
        v_seq := v_seq + 1;
        v_hash := encode(sha256(convert_to(v_prev || '|' || v_seq || '|' || r.body, 'UTF8')), 'hex');
        b := r.body::jsonb;
        INSERT INTO audit_events (id, workspace_id, seq, action, request_id, agent_id, decision, body, prev_hash, hash, created_at)
        VALUES (r.event_id, p_workspace, v_seq, b->>'action', (b->>'request_id')::uuid, (b->>'agent_id')::uuid, b->>'decision',
                r.body, v_prev, v_hash, (b->>'at')::timestamptz);
        v_prev := v_hash;
        v_done := v_done || r.id;
    END LOOP;
    IF cardinality(v_done) > 0 THEN
        DELETE FROM audit_outbox WHERE id = ANY (v_done);
        UPDATE audit_heads SET seq = v_seq, hash = v_prev WHERE workspace_id = p_workspace;
    END IF;
    RETURN cardinality(v_done);
END $$;
"""

# For the worker: finishes what a crashed gateway left behind.
SEAL_ALL = """
CREATE FUNCTION seal_all_audit() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE v_workspace uuid; v_count integer := 0;
BEGIN
    FOR v_workspace IN SELECT DISTINCT workspace_id FROM audit_outbox ORDER BY 1 LOOP
        v_count := v_count + seal_audit(v_workspace);
    END LOOP;
    RETURN v_count;
END $$;
"""

GRANTS = """
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentguard_app') THEN
        REVOKE ALL ON audit_outbox FROM agentguard_app;
        GRANT EXECUTE ON FUNCTION enqueue_audit(uuid, uuid, text), seal_audit(uuid), seal_all_audit() TO agentguard_app;
    END IF;
END $$;
"""


def upgrade() -> None:
    op.create_table(
        "audit_outbox",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("event_id", sa.UUID(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["workspace_id"],
            ["workspaces.id"],
            name=op.f("fk_audit_outbox_workspace_id_workspaces"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_outbox")),
    )
    op.create_index("ix_audit_outbox_workspace", "audit_outbox", ["workspace_id", "id"])
    for sql in (
        ENQUEUE, SEAL, SEAL_ALL,
        "REVOKE EXECUTE ON FUNCTION enqueue_audit(uuid, uuid, text), seal_audit(uuid), seal_all_audit() FROM PUBLIC",
        GRANTS,
    ):  # fmt: skip
        op.execute(sql)


def downgrade() -> None:
    op.execute("SELECT seal_all_audit()")
    op.execute("DROP FUNCTION seal_all_audit(), seal_audit(uuid), enqueue_audit(uuid, uuid, text)")
    op.drop_table("audit_outbox")
