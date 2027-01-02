# fraud-protection-platform
Building an AI-assisted cybersecurity platform that detects, correlates, and mitigates digital fraud across multiple channels, while guiding users through investigation, protection, and recovery.

## Day 1 — Foundation and event ingestion

Detect the signal. Connect the attack. Guide the person. Reduce the damage.

Day 1 implements a common event model and local ingestion API.

## Day 2 — Explainable investigation (no AI training)

[Day 2 contract](docs/day-2.md): read-only correlation of explicitly selected synthetic events, evidence-linked protective guidance and an offline dashboard replay. No confirmed fraud classifications, CVE/TTP mapping or automatic response.

## Quick start (Windows PowerShell)

Extract the archive, open the top-level folder in VS Code, then run:

    cd backend
    py -3.12 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000

On macOS/Linux, use python3 -m venv .venv and .venv/bin/python instead of the Windows Python paths. Python 3.12 was used for validation.

Open http://127.0.0.1:8000/docs. Try GET /health first. Then choose POST /api/v1/events → Try it out, paste the contents of any JSON example and Execute. Copy the returned event ID and try GET /api/v1/events/{event_id}. The response should be the same event.

## Run the tests

Open a second terminal inside backend:

    .\.venv\Scripts\python.exe -m unittest discover -s tests -v

The tests are also compatible with pytest if installed.

## Project structure

- backend/app/models/event.py — Unified Event Model and channel-specific schemas
- backend/app/services/normalisation.py — deterministic indicator extraction
- backend/app/core/repository.py — local SQLite persistence adapter
- backend/app/api/events.py — ingestion and retrieval endpoints
- backend/app/main.py — application factory, startup, validation handling
- backend/tests/ — acceptance tests
- examples/ — fictional car-rental and supplemental channel fixtures
- docs/day-1.md — architecture, data contract, scope and deferred work
- docs/openapi.json — generated API contract
- android/ — local event-report preview
- dashboard/ — synthetic event timeline and investigation replay
- backend/app/services/investigation.py — deterministic cross-channel candidate links and rule-based protective guidance

## Local development only

Use fictional data only. The default local SQLite API has no authentication; protected PostgreSQL mode adds demo access tokens and owner isolation. Connected workspaces support logical deletion and retention; neither mode has production database encryption or malware inspection. Do not bind it to public interfaces. Never submit real OTPs, credentials, full payment-card details, actual sensitive messages or private screenshots. The optional summary is manually sanitised; there is no general-purpose secret scanner yet. URL origins omit paths, query strings and fragments; URLs containing embedded credentials are rejected. Network addresses are supplied observations, not verified attacker attribution.

The database resides in backend/data/events.sqlite3 when started from backend/ and is excluded from Git. SQLite is a zero-service-cost local adapter, not a replacement for the planned Supabase PostgreSQL migration.

## Roadmap boundary

Day 2 starts FraudGraph with direct, unverified candidate links; later milestones implement scoped incident persistence, secure evidence ingestion, AttackSense, CVE references, attack-pattern assessment and TTP mapping, and a full assisted protection/recovery workflow.

## Connected conventional demo

See [local integration setup](docs/conventional-integration.md). The new
synthetic workspace runs correlation and protective guidance automatically,
persists candidate incidents, and connects the dashboard and Android debug
sample submission. Use loopback and fictional data only.

## Interactive fraud assistance

[CyberCopilot and ThreatGuard](docs/interactive-assistance.md) provide
report-scoped structured questions and adaptive protective guidance in the
connected dashboard, with persisted and revisable answers. No model training,
verified fraud verdict or external action is performed.

## RecoveryBridge

[Evidence register and recovery checklist](docs/recovery-bridge.md) organizes
candidate-group event metadata, tracks user-reported material availability and
recovery progress, and exports a local synthetic review packet. No evidence
file upload or external submission is supported.

## Protected PostgreSQL integration (CE-01/02)

The [protected integration guide](docs/protected-integration.md) configures
a local PostgreSQL runtime and owner-scoped access tokens for the connected
workspace, dashboard and Android debug client. The default SQLite demo stays
available. Both modes are synthetic only; no production deployment is implied.

## ThreatGuard alerts (CE-05)

[Protective alert delivery](docs/threatguard-alerts.md) adds automatic evidence-linked
alerts, persistent acknowledgements, dashboard alert review and opt-in Android
debug foreground notifications. Apply PostgreSQL migration 003 before protected
mode. No background interception, push or automatic external mitigation.

## Conventional event detection (CE-10)

[Detection Engine](docs/detection-engine.md) analyzes the normalized six-channel
synthetic reports before correlation, persists versioned evidence-linked
findings in the existing workspace assessment and exposes them in the dashboard.
It remains offline and deterministic. No AI, real-data monitoring, reputation
lookups or attack verdicts; the original event schema and alert policy remain
unchanged.

## Threat intelligence intake (CE-11)

[Threat intelligence catalog](docs/intelligence-catalog.md) refreshes approved
public reference sources (CISA KEV, MITRE ATT&CK Enterprise/Mobile and CAPEC),
stores versioned minimized snapshots and exposes freshness-aware exact lookups.
Project-authored social-engineering reference cues and synthetic examples remain
separate from real-world intelligence. Daily GitHub refresh and an operator CLI
are provided; no user-event lookup calls, model training or automatic mitigation.

## Event intelligence enrichment (CE-12)

[Event intelligence enrichment](docs/intelligence-enrichment.md) joins
report-level detection findings to usable CE-11 reference snapshots.
Provision the catalog with `python -m app.intelligence refresh` (curated only)
or `refresh --live` from backend/. The integrated dashboard exposes reference
evidence, publisher versions and freshness; missing sources degrade without
changing protective guidance. References are not attack verdicts.

## AttackSense (CE-13)

[AttackSense review hypotheses](docs/attack-sense.md) uses report-level
evidence, CE-12 reference context and existing direct candidate links to
surface suspected social-engineering patterns and separate exposure concerns.
It provides alternative explanations and a CVE applicability gate; no
attribution, new graph edges, probability, alert changes or AI.

## Advanced FraudGraph (CE-14)

[Evidence reconstruction](docs/fraud-graph.md) builds bounded reported-time
review paths across existing direct candidate relationships, shows observed
stage cues, bridge reports and separate time-only context in the dashboard,
and feeds unchanged candidate components into incident reconciliation.
No inferred edges, confirmed attack chains, risk scoring or AI.

## Reviewed source intake (CE-15)

[Authorized metadata intake](docs/authorized-intake.md) adds a consent-gated
preview and confirmation API for six fictional source channels, preserves
reported source/time/network metadata and intake provenance, and automatically
runs the existing workspace pipeline only after confirmation. The dashboard
and Android debug client support review of built-in samples. Real-data
collection and production consent/access infrastructure remain deferred.

## Workspace privacy and secure data management (CE-16)

[Privacy lifecycle](docs/workspace-privacy.md) adds owner-scoped controls for
withdrawal of future intake consent, shortening the 30-day rehearsal retention
deadline, bounded expiry sweeping, logical workspace deletion and a minimized
lifecycle audit. The dashboard supports passphrase-encrypted recovery exports.
Apply PostgreSQL migration 004 and its restricted runtime grants before starting
protected mode. Database encryption at rest and production identity/consent
infrastructure remain deployment prerequisites; keep all data fictional.
