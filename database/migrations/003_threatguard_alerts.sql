-- Alert feed shared by dashboard and Android. Source reports remain immutable.
BEGIN;
CREATE TABLE fraud.demo_alert_feeds (
    owner_id uuid NOT NULL DEFAULT fraud.current_owner(),
    workspace_id uuid PRIMARY KEY,
    feed text NOT NULL CHECK (jsonb_typeof(feed::jsonb) = 'object'),
    FOREIGN KEY (owner_id,workspace_id) REFERENCES fraud.demo_workspaces(owner_id,workspace_id)
);
ALTER TABLE fraud.demo_alert_feeds ENABLE ROW LEVEL SECURITY;
ALTER TABLE fraud.demo_alert_feeds FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_scope ON fraud.demo_alert_feeds
    USING (owner_id = fraud.current_owner()) WITH CHECK (owner_id = fraud.current_owner());
REVOKE ALL ON fraud.demo_alert_feeds FROM PUBLIC;
COMMIT;
