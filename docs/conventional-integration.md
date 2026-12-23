# Conventional integration — local synthetic workspace

This work connects the Android report interface, unified event ingestion and
normalization, SQLite persistence, FraudGraph and protective rules, live
dashboard, and automated validation. The previous read-only Day 1/2 APIs and
offline replay remain available. No model training, intelligence feeds,
device monitoring, automatic external actions or confirmed fraud attribution.

## Start the integrated demonstration

Use two terminals from the repository root:

```sh
cd backend
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```sh
cd dashboard
npm ci
npm run dev
```

Open the Vite loopback URL shown. Select **New workspace** and then **Replay
six synthetic reports**. Watch the backend-generated timeline, candidate
relationships, incident state and guidance. The workspace is saved to local
SQLite and can be reopened by its UUID. The frontend polls every 2.5 seconds
and does not substitute offline data if a connected request fails.

To use Android as the report source instead, create an **empty** workspace,
run the local debug APK, install Android platform-tools and run
`adb reverse tcp:8000 tcp:8000` from the host. Paste the workspace ID in
the debug-only Local integration section, select a channel, affirm fictional
data and choose **Send built-in fictional example**. Send website, email,
call, SMS, notification and transaction. The connected dashboard refreshes.
The Android transport sends only the built-in sample for that channel (not
edited draft text); retries use stable per-channel submission IDs. Do not
combine the two full replays unless testing distinct reports. Release builds
retain the no-network manifest; only debug requests Internet permission and
allows cleartext loopback. No call/SMS/storage device permission is added.

## API contracts and persistence

- Create workspace: POST /api/v1/demo/workspaces
- Read snapshot: GET /api/v1/demo/workspaces/{workspace_id}
- Submit report: POST /api/v1/demo/workspaces/{workspace_id}/events
  with `submission_id` (client UUID) and `event` (UEM synthetic submission).
- Candidate lifecycle: PATCH /api/v1/demo/workspaces/{workspace_id}/incidents/{incident_id}
  with `status` (candidate, reviewed, closed) and `expected_revision`.

Every accepted submission automatically normalizes the event, runs the
existing rules, creates/updates evidence-backed candidate incident groups,
and saves the snapshot and retry ledger atomically in a single SQLite
transaction. The 50-report workspace limit intentionally bounds computation
and snapshot size. Concurrent duplicate submissions are serialized; reused
IDs with different normalized data return 409. A matching retry returns the
latest snapshot without creating another event. Workspaces do not share
reports, and the legacy event endpoints cannot return these reports.

Candidate groups are connected components of *direct* cross-channel evidence
edges; a connected group does not imply pairwise edges, confirmed fraud or
attacker attribution. Isolated events remain outside candidate incidents
even if they demand protective attention. Existing incident IDs stay stable
when related observations arrive. A direct bridge can merge candidate
groups, retaining the oldest case ID and recording superseded IDs. New
related evidence reopens a reviewed/closed candidate. Unrelated events do
not alter its status. Revision checks reject stale lifecycle writes.
These are review states, not fraud adjudication. Original UEM records are
unchanged; candidate membership is represented separately.

## What is and is not production-ready

The default setup on this page remains SQLite. The later [protected integration guide](protected-integration.md) adds PostgreSQL persistence and owner-scoped demo authentication without replacing local replay.

- Local snapshot storage is deliberately bounded and simple; PostgreSQL
  adapter for new protected synthetic workspaces is available separately. Existing SQLite data is not backfilled.
- Workspace UUIDs provide local separation, not authentication. The default
  SQLite demo is unauthenticated; protected mode requires a verified token. Bind to loopback only and never use real
  personal/financial data. No automated external action.
- Guidance and all evidence remain unverified. No models, external feeds,
  real-time interception, or inference from an IP address alone.
- Android debug client sends only built-in fixtures over ADB reverse;
  actual OS execution is tested by the separate Android emulator acceptance job.
  Physical handset behavior remains a separate acceptance check.
- CI checks the backend suite, dashboard unit and browser tests, Android
  JVM/build and Kotlin-to-backend contract, and existing PostgreSQL schema
  separately. Browser and Android build require the corresponding runtime.
  The emulator job also connects an installed debug app and the dashboard
  to the same disposable protected PostgreSQL workspace. See
  [emulator verification](emulator-verification.md).

## Test assertions

The six-report car-rental replay must produce six records, seven direct
candidate links across five linked events, one distinct candidate incident,
and a separate transaction observation that raises workspace-level
`protect_now` guidance. Related evidence, not proximity alone, drives links.
The test suite verifies retries, cross-workspace isolation, transaction
persistence, concurrent writes, candidate merges, lifecycle revision
conflicts, and reopening with new evidence.
