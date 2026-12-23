-- Owner-scoped connected workspace on top of UEM migration 001.
-- Apply as migration owner, not the runtime role. No direct-client grants.
BEGIN;

CREATE TABLE fraud.demo_workspaces (
    owner_id uuid NOT NULL DEFAULT fraud.current_owner(),
    workspace_id uuid PRIMARY KEY,
    snapshot text NOT NULL CHECK (jsonb_typeof(snapshot::jsonb) = 'object'),
    UNIQUE (owner_id, workspace_id)
);
CREATE TABLE fraud.demo_workspace_events (
    owner_id uuid NOT NULL DEFAULT fraud.current_owner(),
    workspace_id uuid NOT NULL,
    event_id uuid NOT NULL,
    PRIMARY KEY (workspace_id,event_id),
    UNIQUE (owner_id,workspace_id,event_id),
    FOREIGN KEY (owner_id,workspace_id) REFERENCES fraud.demo_workspaces(owner_id,workspace_id),
    FOREIGN KEY (owner_id,event_id) REFERENCES fraud.events(owner_id,event_id)
);
CREATE TABLE fraud.demo_submissions (
    owner_id uuid NOT NULL DEFAULT fraud.current_owner(),
    workspace_id uuid NOT NULL,
    submission_id uuid NOT NULL,
    payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY(workspace_id,submission_id),
    FOREIGN KEY (owner_id,workspace_id) REFERENCES fraud.demo_workspaces(owner_id,workspace_id)
);
CREATE TABLE fraud.demo_assistance (
    owner_id uuid NOT NULL DEFAULT fraud.current_owner(),
    workspace_id uuid NOT NULL,
    event_id uuid NOT NULL,
    history text NOT NULL CHECK (jsonb_typeof(history::jsonb) = 'array' AND jsonb_array_length(history::jsonb) <= 30),
    PRIMARY KEY (workspace_id,event_id),
    FOREIGN KEY (owner_id,workspace_id,event_id) REFERENCES fraud.demo_workspace_events(owner_id,workspace_id,event_id)
);
CREATE TABLE fraud.demo_recovery (
    owner_id uuid NOT NULL DEFAULT fraud.current_owner(),
    workspace_id uuid NOT NULL,
    event_id uuid NOT NULL,
    history text NOT NULL CHECK (jsonb_typeof(history::jsonb) = 'array' AND jsonb_array_length(history::jsonb) <= 250),
    PRIMARY KEY (workspace_id,event_id),
    FOREIGN KEY (owner_id,workspace_id,event_id) REFERENCES fraud.demo_workspace_events(owner_id,workspace_id,event_id)
);
CREATE INDEX ix_demo_workspaces_owner ON fraud.demo_workspaces(owner_id);
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['demo_workspaces','demo_workspace_events','demo_submissions','demo_assistance','demo_recovery']
    LOOP
        EXECUTE format('ALTER TABLE fraud.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE fraud.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY owner_scope ON fraud.%I USING (owner_id = fraud.current_owner()) WITH CHECK (owner_id = fraud.current_owner())', t);
        EXECUTE format('REVOKE ALL ON fraud.%I FROM PUBLIC', t);
    END LOOP;
END $$;
COMMIT;
