"""audit chain functions, append-only trigger and least-privilege grants

Revision ID: 0002
Revises: 0001
"""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

APPEND = """
CREATE FUNCTION append_audit(p_workspace uuid, p_id uuid, p_body text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    v_seq bigint; v_prev varchar(64); v_hash varchar(64); b jsonb := p_body::jsonb;
BEGIN
    INSERT INTO audit_heads (workspace_id, seq, hash, pruned_seq, pruned_hash)
    VALUES (p_workspace, 0, repeat('0', 64), 0, repeat('0', 64)) ON CONFLICT DO NOTHING;
    SELECT seq + 1, hash INTO v_seq, v_prev FROM audit_heads WHERE workspace_id = p_workspace FOR UPDATE;
    v_hash := encode(sha256(convert_to(v_prev || '|' || v_seq || '|' || p_body, 'UTF8')), 'hex');
    INSERT INTO audit_events (id, workspace_id, seq, action, request_id, agent_id, decision, body, prev_hash, hash, created_at)
    VALUES (p_id, p_workspace, v_seq, b->>'action', (b->>'request_id')::uuid, (b->>'agent_id')::uuid, b->>'decision',
            p_body, v_prev, v_hash, (b->>'at')::timestamptz);
    UPDATE audit_heads SET seq = v_seq, hash = v_hash WHERE workspace_id = p_workspace;
    RETURN v_seq;
END $$;
"""

# Retention removes a prefix of the chain and records where verification must resume. The 30-day
# floor is enforced here so that a compromised gateway cannot erase recent history.
PRUNE = """
CREATE FUNCTION prune_audit(p_workspace uuid, p_before timestamptz) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    v_cutoff timestamptz := least(p_before, now() - interval '30 days'); v_seq bigint; v_hash varchar(64); v_count bigint;
BEGIN
    PERFORM 1 FROM audit_heads WHERE workspace_id = p_workspace FOR UPDATE;
    SELECT coalesce(min(seq) - 1, (SELECT seq FROM audit_heads WHERE workspace_id = p_workspace)) INTO v_seq
    FROM audit_events WHERE workspace_id = p_workspace AND created_at >= v_cutoff;
    SELECT hash INTO v_hash FROM audit_events WHERE workspace_id = p_workspace AND seq = v_seq;
    IF v_hash IS NULL THEN RETURN 0; END IF;
    PERFORM set_config('agentguard.pruning', 'on', true);
    DELETE FROM audit_events WHERE workspace_id = p_workspace AND seq <= v_seq;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    PERFORM set_config('agentguard.pruning', 'off', true);
    UPDATE audit_heads SET pruned_seq = v_seq, pruned_hash = v_hash WHERE workspace_id = p_workspace;
    RETURN v_count;
END $$;
"""

GUARD = """
CREATE FUNCTION audit_events_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('agentguard.pruning', true) = 'on' THEN RETURN OLD; END IF;
    RAISE EXCEPTION 'audit_events is append-only';
END $$;
"""

# The role is created by infrastructure/docker/postgres-init.sh. Without it (a single-role managed
# database) the trigger still applies but the runtime could disable it; docs/deployment.md covers this.
GRANTS = """
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentguard_app') THEN
        GRANT USAGE ON SCHEMA public TO agentguard_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO agentguard_app;
        REVOKE ALL ON audit_events, audit_heads, alembic_version FROM agentguard_app;
        GRANT SELECT ON audit_events, audit_heads TO agentguard_app;
        GRANT EXECUTE ON FUNCTION append_audit(uuid, uuid, text), prune_audit(uuid, timestamptz) TO agentguard_app;
    END IF;
END $$;
"""


def upgrade() -> None:
    for sql in (
        APPEND, PRUNE, GUARD,
        "CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION audit_events_guard()",
        "CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION audit_events_guard()",
        "REVOKE EXECUTE ON FUNCTION append_audit(uuid, uuid, text), prune_audit(uuid, timestamptz) FROM PUBLIC",
        GRANTS,
    ):  # fmt: skip
        op.execute(sql)


def downgrade() -> None:
    op.execute("DROP TRIGGER audit_events_no_truncate ON audit_events")
    op.execute("DROP TRIGGER audit_events_append_only ON audit_events")
    op.execute(
        "DROP FUNCTION audit_events_guard(), prune_audit(uuid, timestamptz), append_audit(uuid, uuid, text)"
    )
