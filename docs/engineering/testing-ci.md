# Day 1 — Testing and CI foundation

Engineer 3. CI spans the four executable workstreams. The security documents are a design review, not automated control enforcement.

## Local checks

From backend/ with dependencies installed:

    python -m unittest discover -s tests -v

From dashboard/:

    npm ci
    npm test
    npm run build

From repository root (fresh local PostgreSQL test database):

    psql -X -v ON_ERROR_STOP=1 -d fraud_dev -f database/migrations/001_uem_v1.sql
    psql -X -v ON_ERROR_STOP=1 -d fraud_dev -f database/tests/acceptance.sql

From android/ with Gradle 8.9, JDK 17 and Android SDK 35 available:

    ./gradlew :app:testDebugUnitTest :app:assembleDebug

The additional backend tests use disposable SQLite stores and synthetic submissions. They exercise the exact six-channel fixtures, secret-bearing URL minimisation (including saved payloads), reject nested unknown fields/client verdicts, enforce bounds, distinguish IPv6 host/role provenance, preserve timestamps and confirm that repeated events are not automatically linked.

## GitHub Actions

The workflow runs on PRs, pushes to main, and manual dispatch. A discovery job reports which components are present because Day 1 PRs are independent. Workstream jobs run when their files exist; an absent workstream is explicitly skipped, not tested. After all Day 1 PRs are merged, dispatch or check a main-branch run for all four jobs.

- Backend: Python 3.12, UEM/SQLite acceptance tests.
- Dashboard: Node 24, locked npm dependencies, unit tests and static production bundle.
- Database: disposable PostgreSQL 16 service and rollback-only SQL acceptance transaction.
- Android: JDK 17, Gradle 8.9, SDK 35, JVM unit tests and debug build.

CI is read-only with respect to repository contents. No actual records, API keys, user credentials, hosted deployment or paid services are required. The PostgreSQL service uses a dummy password limited to the disposable CI container. Jobs have timeouts and cancel superseded runs; GitHub-hosted minutes are subject to the repository's plan/allowance, so check usage before increasing run frequency.

## Cross-component contract checks

The backend suite now compares the six dashboard fixtures against API-created records (excluding only generated event IDs and ingestion timestamps), including retrieval after restart. The Android CI job explicitly provisions the SDK command-line tools, exports actual fictional Kotlin sample submissions from its unit test, and checks all six with the backend's local API and SQLite persistence. No device permissions, live Android requests, or deployed API are required. The exporter writes only when `UEM_CONTRACT_OUT` is supplied; the file stays in the runner temporary directory.

These checks validate the boundaries, not a connected mobile-to-dashboard runtime. The dashboard still reads static fixtures, the Android application previews JSON, and PostgreSQL is tested separately from the SQLite runtime adapter.

Before requiring checks on main, verify a successful integrated run. Official actions are referenced by major-version tags; pin reviewed commit SHAs and add dependency/secret scanning as part of supply-chain hardening. No workflow uploads APKs or data artifacts. The dashboard CI job also runs the existing Chromium browser smoke test; the local steps remain available in dashboard/README.md.

Merge after backend, dashboard, database and Android foundations. Follow security verification backlog before live deployment.
