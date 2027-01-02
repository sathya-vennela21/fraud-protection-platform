-- CI-ONLY bootstrap for a disposable isolated local test database.
-- Do not use these dummy login credentials outside CI or local automated tests.
CREATE ROLE fraud_runtime_test LOGIN PASSWORD 'ci-only-fraud-runtime'
    NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
GRANT USAGE ON SCHEMA fraud TO fraud_runtime_test;
GRANT EXECUTE ON FUNCTION fraud.current_owner() TO fraud_runtime_test;
GRANT SELECT, INSERT ON fraud.events, fraud.network_observations, fraud.indicators,
    fraud.demo_workspaces, fraud.demo_workspace_events, fraud.demo_submissions,
    fraud.demo_assistance, fraud.demo_recovery TO fraud_runtime_test;
GRANT UPDATE (snapshot) ON fraud.demo_workspaces TO fraud_runtime_test;
GRANT UPDATE (history) ON fraud.demo_assistance, fraud.demo_recovery TO fraud_runtime_test;
GRANT SELECT, INSERT ON fraud.demo_alert_feeds TO fraud_runtime_test;
GRANT UPDATE (feed) ON fraud.demo_alert_feeds TO fraud_runtime_test;
GRANT SELECT, INSERT ON fraud.demo_workspace_privacy, fraud.demo_privacy_audit TO fraud_runtime_test;
GRANT UPDATE (revision,expires_at,intake_withdrawn_at) ON fraud.demo_workspace_privacy TO fraud_runtime_test;
GRANT EXECUTE ON FUNCTION fraud.purge_demo_workspace(uuid) TO fraud_runtime_test;
