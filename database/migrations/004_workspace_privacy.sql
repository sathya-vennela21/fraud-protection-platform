-- CE-16: apply as database administrator (backfill existing owner-scoped demos).
-- Runtime role has no direct DELETE, TRUNCATE, or arbitrary audit update.
BEGIN;
CREATE TABLE fraud.demo_workspace_privacy (
    owner_id uuid NOT NULL DEFAULT fraud.current_owner(),
    workspace_id uuid PRIMARY KEY,
    revision integer NOT NULL CHECK (revision >= 0),
    policy_started_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > policy_started_at AND expires_at <= policy_started_at + interval '720 hours'),
    intake_withdrawn_at timestamptz CHECK (intake_withdrawn_at IS NULL OR intake_withdrawn_at >= policy_started_at),
    FOREIGN KEY (owner_id,workspace_id) REFERENCES fraud.demo_workspaces(owner_id,workspace_id)
);
CREATE INDEX ix_demo_privacy_expiry ON fraud.demo_workspace_privacy(owner_id,expires_at);
CREATE TABLE fraud.demo_privacy_audit (
    owner_id uuid NOT NULL DEFAULT fraud.current_owner(),
    workspace_id uuid NOT NULL,
    audit_id uuid NOT NULL,
    action text NOT NULL CHECK (action IN ('workspace_created','workspace_migrated','report_accepted',
        'incident_updated','assistance_answered','recovery_updated','alert_acknowledged','intake_withdrawn','retention_shortened')),
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (workspace_id,audit_id),
    FOREIGN KEY (owner_id,workspace_id) REFERENCES fraud.demo_workspaces(owner_id,workspace_id)
);
CREATE INDEX ix_demo_audit_time ON fraud.demo_privacy_audit(owner_id,workspace_id,recorded_at DESC);

-- For old workspaces establish the policy at migration time, not an invented
-- historical creation time. gen_random_uuid is a PostgreSQL built-in.
INSERT INTO fraud.demo_workspace_privacy(owner_id,workspace_id,revision,policy_started_at,expires_at)
SELECT owner_id,workspace_id,0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP+interval '720 hours'
FROM fraud.demo_workspaces;
INSERT INTO fraud.demo_privacy_audit(owner_id,workspace_id,audit_id,action,recorded_at)
SELECT owner_id,workspace_id,gen_random_uuid(),'workspace_migrated',CURRENT_TIMESTAMP
FROM fraud.demo_workspaces;

ALTER TABLE fraud.demo_workspace_privacy ENABLE ROW LEVEL SECURITY;
ALTER TABLE fraud.demo_workspace_privacy FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON fraud.demo_workspace_privacy
    USING (owner_id=fraud.current_owner()) WITH CHECK (owner_id=fraud.current_owner());
ALTER TABLE fraud.demo_privacy_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE fraud.demo_privacy_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON fraud.demo_privacy_audit
    USING (owner_id=fraud.current_owner()) WITH CHECK (owner_id=fraud.current_owner());
REVOKE ALL ON fraud.demo_workspace_privacy,fraud.demo_privacy_audit FROM PUBLIC;

-- Narrow owner-scoped deletion capability. Even a privileged function owner
-- uses explicit owner filters on every statement. Only the trusted application
-- role receives EXECUTE; it sets the owner after authenticating the caller.
-- Fixed names, no dynamic SQL, and no caller-supplied owner.
CREATE FUNCTION fraud.purge_demo_workspace(target uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    scope uuid := fraud.current_owner();
    owned_events uuid[];
BEGIN
    IF scope IS NULL THEN RETURN false; END IF;
    PERFORM 1 FROM fraud.demo_workspaces
     WHERE owner_id=scope AND workspace_id=target FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT array_agg(event_id) INTO owned_events FROM fraud.demo_workspace_events
     WHERE owner_id=scope AND workspace_id=target;
    DELETE FROM fraud.demo_assistance WHERE owner_id=scope AND workspace_id=target;
    DELETE FROM fraud.demo_recovery WHERE owner_id=scope AND workspace_id=target;
    DELETE FROM fraud.demo_alert_feeds WHERE owner_id=scope AND workspace_id=target;
    DELETE FROM fraud.demo_submissions WHERE owner_id=scope AND workspace_id=target;
    DELETE FROM fraud.demo_privacy_audit WHERE owner_id=scope AND workspace_id=target;
    DELETE FROM fraud.demo_workspace_privacy WHERE owner_id=scope AND workspace_id=target;
    DELETE FROM fraud.demo_workspace_events WHERE owner_id=scope AND workspace_id=target;
    -- Network observations and indicators cascade with their event. Preserve
    -- any event still referenced by another workspace (not normally possible
    -- through the API).
    DELETE FROM fraud.events e WHERE e.owner_id=scope AND e.event_id=ANY(owned_events)
      AND NOT EXISTS (SELECT 1 FROM fraud.demo_workspace_events m
                      WHERE m.owner_id=scope AND m.event_id=e.event_id);
    DELETE FROM fraud.demo_workspaces WHERE owner_id=scope AND workspace_id=target;
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION fraud.purge_demo_workspace(uuid) FROM PUBLIC;
COMMIT;
