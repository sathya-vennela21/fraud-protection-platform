# Day 1 — PostgreSQL database foundation

Engineer 1. This migration introduces an owner-scoped persistence design compatible with Unified Event Model v1.0. The running backend **still uses SQLite**: authentication, verified owner scope, PostgreSQL adapter and migration of real data are future work. No service provisioning or database credentials are required.

## Schema

- fraud.events: composite primary key (owner_id, event_id), immutable event schema version, typed channel and matching JSONB source, occurrence/capture/ingestion times, original offset, context, consent, unverified state. Day 1 risk score and incident ID must be NULL.
- fraud.network_observations: zero or more observations with ordinal, host IP (PostgreSQL inet), optional port, explicit role/protocol, supplied observation time and provenance; composite owner/event FK.
- fraud.indicators: zero or more indicators with ordinal, kind, value, supporting field path, role and provenance; composite owner/event FK.

The API adapter must validate the complete source/context with Pydantic before inserting. Database checks guard structural invariants but do not replace schema validation or secret minimisation. API response arrays are reconstructed in ordinal order; related_event_ids is empty until correlation exists. owner_id is an internal server-derived column, not a client-controlled UEM field.

Indexes support owner-scoped chronology, channel queries, entity matches and network role/IP lookups. An indicator match alone does not establish an incident or identify an attacker. No evidence, risk scoring, CVEs or TTPs added today.

## Run on a disposable PostgreSQL database

Install PostgreSQL locally or use a throwaway PostgreSQL container. Set a local connection string securely in your shell, or use the default local psql connection. Run once from the repository root:

    psql -X -v ON_ERROR_STOP=1 -d fraud_dev -f database/migrations/001_uem_v1.sql
    psql -X -v ON_ERROR_STOP=1 -d fraud_dev -f database/tests/acceptance.sql

The migration requires an empty fraud schema and is atomic; never run it against an existing production schema. The acceptance script uses a temporary database role inside a rolled-back transaction; run with a migration/test administrator (not an application identity). It checks six channels, shared indicators, host/port and channel constraints, consent, no client verdict, owner isolation, child references and cascades. No destructive down migration is included; use an isolated scratch DB for experimentation.

## Future server adapter

For each authenticated operation, use a transaction, a non-superuser/non-BYPASSRLS service role with narrowly scoped grants to this schema/function/tables, and a transaction-local owner scope set from verified authentication using a bound parameter:

    SELECT set_config('app.owner_id', $1, true);

Never expose that role or SQL access to clients: custom settings can be changed by anyone with direct SQL access. Without valid scope, RLS hides rows. Migration and admin roles remain separately controlled. Insert event, ordered network observations and indicators in one transaction; read all three under the same owner scope. Delete by owner/event with cascade. Pooling must reset transaction context; no connection-global owner settings. These are planned integration steps, not implemented in the Day 1 FastAPI server.

For Supabase, review and establish an auth.uid()-based direct-client policy if direct client access is needed, or keep all traffic behind the verified backend and avoid public schema exposure. Do not grant anon/authenticated direct access to these tables. RLS is not encryption, an authentication mechanism, or a substitute for the security deployment gates.

Synthetic data only until production security controls are implemented. Merge after backend PR #1.

## Integrated workspace

Apply migration `002_integrated_workspace.sql` after migration 001. It adds
owner-scoped workspace snapshots, idempotency, observation membership and
assistance/recovery ledgers with forced RLS. The PostgreSQL adapter writes
normalized UEM observations and the investigation snapshot in one transaction.
See [protected integration](../docs/protected-integration.md) for restricted
role setup and tests. Never deploy the disposable CI role.

## ThreatGuard alerts

Apply `003_threatguard_alerts.sql` after 001 and 002. The private owner-scoped
feed is written atomically with the report or assistance answer. See
[CE-05](../docs/threatguard-alerts.md) for the additional runtime-role grants.


### CE-16 workspace privacy

Apply `004_workspace_privacy.sql` after 003 as the database administrator.
It creates owner-scoped privacy policy and audit tables, backfills existing
demo workspaces, and provides a narrow owner-checked workspace purge function.
Grant runtime SELECT/INSERT on both tables, UPDATE only on policy revision,
expiry and withdrawal columns, and EXECUTE on the purge function as specified
in [protected setup](../docs/protected-integration.md). Do not grant direct
DELETE/TRUNCATE or audit updates. See [privacy lifecycle](../docs/workspace-privacy.md).
