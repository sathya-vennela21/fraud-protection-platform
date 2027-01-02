# CE-01 / CE-02 — PostgreSQL integration and authorized orchestration

This adds a zero-service-cost, **protected synthetic prototype**, not a production
identity service or a public deployment. The default local SQLite demonstration
continues to work without credentials. Select protected mode explicitly to run
all connected operations against PostgreSQL using a server-verified access token.

## Shared architecture

Dashboard / Android debug → bearer authentication → owner-scoped workspace API
→ single transaction → UEM normalization, event/indicator/network persistence,
FraudGraph, candidate incident handling, protective guidance, CyberCopilot and
RecoveryBridge. No model training, external action, or real device monitoring. [ThreatGuard alerts](threatguard-alerts.md) are available through a scoped feed and optional foreground debug notifications.

- Migration 001 provides normalized UEM tables; migration 002 adds owner-scoped
  workspace snapshots, membership, idempotency, assistance and recovery ledgers.
  The PostgreSQL adapter inserts the normalized observations and associated
  workspace snapshot/ledger atomically. A failed write rolls back all of them.
- All writes lock the workspace row before reading; identical retries return the
  current snapshot without duplicating events. Read multi-record views use a
  consistent read-only transaction. SQLite uses the same orchestration methods
  with its own transaction lock.
- Owner UUID is resolved only from an operator-issued opaque bearer token, not
  a header, query parameter, or workspace UUID. Tokens are randomly generated,
  stored as SHA-256 digests on the server, compared in constant time and sent in
  the Authorization header. Tokens are held in client memory only. Invalid or
  missing protected-mode credentials receive 401; foreign/unknown workspace
  identifiers receive 404.
- PostgreSQL enforces owner RLS with transaction-local owner scope, composite
  foreign keys and a non-owner, non-superuser runtime role. The trusted backend
  alone has database credentials; clients must not connect directly to SQL.
- Protected mode disables legacy unauthenticated event/investigation APIs. It
  does not fall back to SQLite when PostgreSQL startup checks fail.
  API responses opt out of caching. No real reports or secret values allowed.

## Run a protected demo (local PostgreSQL 16)

Use a **fresh disposable database**. Apply migrations as the database administrator (004 backfills existing demo owner scopes):

```sh
psql -X -v ON_ERROR_STOP=1 -d fraud_demo -f database/migrations/001_uem_v1.sql
psql -X -v ON_ERROR_STOP=1 -d fraud_demo -f database/migrations/002_integrated_workspace.sql
psql -X -v ON_ERROR_STOP=1 -d fraud_demo -f database/migrations/003_threatguard_alerts.sql
psql -X -v ON_ERROR_STOP=1 -d fraud_demo -f database/migrations/004_workspace_privacy.sql
```

As the migration owner / database administrator create a dedicated runtime login
with a unique password (use the interactive psql password command, not a
hardcoded password). Example SQL privileges:

```sql
CREATE ROLE fraud_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
-- Set the password interactively with psql: \password fraud_runtime
GRANT USAGE ON SCHEMA fraud TO fraud_runtime;
GRANT EXECUTE ON FUNCTION fraud.current_owner() TO fraud_runtime;
GRANT SELECT, INSERT ON fraud.events, fraud.network_observations, fraud.indicators,
  fraud.demo_workspaces, fraud.demo_workspace_events, fraud.demo_submissions,
  fraud.demo_assistance, fraud.demo_recovery, fraud.demo_alert_feeds TO fraud_runtime;
GRANT UPDATE (snapshot) ON fraud.demo_workspaces TO fraud_runtime;
GRANT UPDATE (history) ON fraud.demo_assistance, fraud.demo_recovery TO fraud_runtime;
GRANT UPDATE (feed) ON fraud.demo_alert_feeds TO fraud_runtime;
GRANT SELECT, INSERT ON fraud.demo_workspace_privacy, fraud.demo_privacy_audit TO fraud_runtime;
GRANT UPDATE (revision,expires_at,intake_withdrawn_at) ON fraud.demo_workspace_privacy TO fraud_runtime;
GRANT EXECUTE ON FUNCTION fraud.purge_demo_workspace(uuid) TO fraud_runtime;
```

The runtime role must not own migration objects, create objects in the fraud
schema, assume elevated roles, have BYPASSRLS or be granted direct-client use.
Never deploy database/tests/protected_role.sql: it is only for disposable CI.

From the repository root, create a new private token digest file **outside the
repo**. The script refuses to overwrite an existing file; provision two owners
to demonstrate isolation.

```sh
python backend/scripts/provision_demo_tokens.py /private/path/fraud-tokens.json --owners 2
```

Keep the printed plaintext tokens private. Only digest-to-owner mappings are
stored in the file. In a private terminal, configure the backend using the
runtime login (not the migration owner):

```sh
cd backend
python -m pip install -r requirements.txt
export FRAUD_MODE=protected
export FRAUD_DATABASE_URL='<runtime PostgreSQL DSN>'
export FRAUD_TOKEN_FILE='/private/path/fraud-tokens.json'
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The dashboard uses its existing fixed loopback proxy. Start it as usual.
The workspace controls show protected mode, require an access token, and
keep it in memory; returning to offline replay clears the token. Create a
workspace, replay the six fixtures, select Call, answer CyberCopilot, update
RecoveryBridge and reconnect with the same token. Another owner's token cannot
open that workspace. For Android debug, use the existing ADB reverse procedure,
paste both the workspace UUID and matching token, affirm synthetic data, and
send a built-in example. Release builds still have no network permission.
The local SQLite mode remains available when all three configuration variables
are unset. Do not reuse existing SQLite workspace UUIDs in PostgreSQL; no backfill
or migration of existing workspace data is implemented.

## Validation

The existing local integration suite stays in CI. Protected database tests
exercise two-owner authorization, unauthenticated denial, normalized persistence,
the six-report investigation, assistance and recovery, concurrent and idempotent
submissions, explicit rollback, and missing scope. Run against a disposable
migrated database using the restricted runtime test login:

```sh
cd backend
FRAUD_TEST_DSN='<disposable runtime DSN>' python -m unittest tests.test_protected_postgres -v
```

The dashboard browser smoke runs both local and protected modes in CI. Android
JVM tests validate header formatting and stable fixture payloads, and the
existing Kotlin-to-backend contract is checked; a physical device/emulator
demo is still separate.

## Not production-ready

No public exposure, real users, OAuth/OIDC, token expiry/automatic rotation,
MFA, identity recovery, rate limiting, production-wide audit/retention policy, secrets
management service, production TLS/reverse-proxy setup, evidence vault,
real monitoring, or production database migration/backfill. Operator revokes
or rotates demo tokens by replacing the digest file securely and restarting the
backend. Use a local trusted network only, bind the backend to loopback, and
never send actual personal or financial evidence. Postgres credentials and
token files must stay out of Git and logs.
