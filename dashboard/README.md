# Fraud Protection Dashboard — Day 1

Engineer 5 · React + Vite · local read-only demonstration.

The first dashboard visualises six synthetic car-rental scenario event records across website, email, call, SMS, notification and transaction channels. It uses the same UEM v1.0 response model as the Day 1 backend.

## Run locally

Requirements: Node.js 22.12+ (validated on Node 24) and npm.

    cd dashboard
    npm ci
    npm run dev

Open the localhost URL printed by Vite (normally http://127.0.0.1:5173). For a production bundle:

    npm test
    npm run build
    npm run preview

No backend connection, credentials, API key, subscriptions or cloud deployment is required. No user input is uploaded. Search and filter operate only on the built-in fictional data.

## What works

- Computed event count, distinct source channels, distinct indicator type/value pairs, actual incident-link count.
- Clickable channel distribution, case-insensitive source/indicator search, channel filter, oldest/newest sorting and reset.
- Select an event to inspect channel-specific fields, reported and ingestion time (IST), IP/port **observation roles**, provenance, extracted indicators and assessment state.
- Responsive desktop/mobile layout with keyboard-accessible controls and a data/privacy dialog.
- Explicit unverified state; null risk is displayed as “Not assessed”, null incident is “Not linked”. The timeline is not an established attack chain.
- No external requests or clickable report URLs; all fixture values rendered as text.

## Fixture contract

The six built-in records in src/data/events.json are generated from the backend's fictional fixtures by scripts/regenerate_fixtures.py. Each record includes the server output schema, deterministic demo ID, synthetic receipt time and unverified provenance. No real data should be added.

After backend PR #1 is merged, with Python dependencies from backend/requirements.txt installed, regenerate from the repository root:

    python dashboard/scripts/regenerate_fixtures.py

The existing JSON is already committed, so frontend builds are independent of Python. The generation script refuses non-synthetic submissions. It is not a privacy validator; do not feed it real data.

## Verification

- npm test: six unit tests for the fixture contract, summary counts, filtering/search, sorting, selection fallback, timestamp/masked amount formatting.
- npm run build: creates a deployable static bundle in dist/ (not tracked).
- Optional browser smoke checks: install Python Playwright and its Chromium binary, start the built preview on port 4173, then run python tests/browser_smoke.py. Set CHROMIUM_EXECUTABLE if using a locally installed supported Chromium binary.

    npm run build
    npm run preview -- --port 4173
    python -m pip install playwright
    python -m playwright install chromium
    python tests/browser_smoke.py

Run the preview server in a separate terminal. The browser check covers navigation, filters, display of metadata, empty state, privacy dialog, no report links, no external network traffic, and mobile layout.

## Future integration

A later contribution will implement authenticated, owner-scoped event list and detail APIs; use an API adapter and an explicit opt-in to live data. Do not simply expose the local Day 1 server or replace fixtures with real reports. Evidence, alerts, graphs, correlation and CVE/TTP assessment are outside Day 1. The security foundation must be applied before real data is processed.

Branch scope: dashboard/ only. Merge after the Day 1 backend PR; the static demo can be reviewed independently.

## Day 2 — Investigation replay

The Fraud investigation panel switches between two backend-generated synthetic windows, before and after reported disclosure. It shows direct candidate matches, separate unlinked observations and evidence-backed protective actions. No live API calls, model or external enrichment. Regenerate from the repository root with `python dashboard/scripts/regenerate_investigation.py` after regenerating event fixtures; the backend test checks exact equality to the engine. See [Day 2 contract](../docs/day-2.md).

## Connected workspace

Run the local backend on 127.0.0.1:8000, then the Vite dev or preview server.
New workspace, replay and reconnect use the local fixed proxy. Workspace
state is persisted and polled. Offline replay remains an explicitly separate
mode. See [integration setup](../docs/conventional-integration.md).

## Interactive assistance

Select a report in a connected workspace to access CyberCopilot questions
and adaptive ThreatGuard guidance. Only structured yes/no/not-sure answers
are accepted. Answers are revisable and scoped to the selected report.
See [interactive assistance](../docs/interactive-assistance.md).

## RecoveryBridge

In connected mode, select a report to view its candidate-group evidence
register, conditional recovery steps, review summary and local JSON export.
Statuses are user-reported and stored for the selected report. See
[RecoveryBridge](../docs/recovery-bridge.md).

## Protected mode

The configured backend advertises protected PostgreSQL or local SQLite mode.
Protected mode requires an operator-issued demo token, held in browser memory
and sent only to the fixed loopback API. Disconnect clears the token. See
[protected integration](../docs/protected-integration.md).

## ThreatGuard alert panel

Connected workspaces automatically display the evidence-scoped alert feed.
Review the anchor report, acknowledge notifications, and inspect persisted
history. See [CE-05 alert delivery](../docs/threatguard-alerts.md).
