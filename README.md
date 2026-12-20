# fraud-protection-platform
Building an AI-assisted cybersecurity platform that detects, correlates, and mitigates digital fraud across multiple channels, while guiding users through investigation, protection, and recovery.

## Day 1 — Foundation and event ingestion

Detect the signal. Connect the attack. Guide the person. Reduce the damage.

Day 1 implements a common event model and local ingestion API. No threat detection, correlation, or attack classification yet.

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
- android/ and dashboard/ — reserved folders for later milestones
- backend/app/threat_intelligence/ — isolated, offline-first intelligence intake; only authored synthetic fixtures are approved
- docs/threat-intelligence-sources.md — source inventory, licensing status, evidence semantics and approval policy

## Local development only

Use fictional data only. The API has no authentication, production encryption, deletion workflow, access control or malware inspection. Do not bind it to public interfaces. Never submit real OTPs, credentials, full payment-card details, actual sensitive messages or private screenshots. The optional summary is manually sanitised; there is no general-purpose secret scanner yet. URL origins omit paths, query strings and fragments; URLs containing embedded credentials are rejected. Network addresses are supplied observations, not verified attacker attribution.

The database resides in backend/data/events.sqlite3 when started from backend/ and is excluded from Git. SQLite is a zero-service-cost local adapter, not a replacement for the planned Supabase PostgreSQL migration.

## Roadmap boundary

Later milestones implement detection, evidence ingestion, FraudGraph, AttackSense, CVE references, attack-pattern assessment and TTP mapping, and then assisted protection/recovery. These intelligence fields are deliberately not implemented on Day 1.
