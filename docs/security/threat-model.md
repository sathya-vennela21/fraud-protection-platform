# Threat model — initial MVP

## Scope and assets

The MVP accepts user-assisted suspicious web, SMS, call, email, transaction and notification reports. Its goal is to preserve trustworthy observations for later correlation and assistance, not to attribute an event to an attacker. Active website inspection, provider integrations, evidence uploads, authentication, automated detection and incident creation are not part of Day 1.

Protected assets:
- User identity, device and contact identifiers, sender/caller information, financial references and report context.
- Event integrity, timestamps, source/entry-point provenance, extracted indicators and future incident relationships.
- Future uploaded evidence, access records, report exports, storage encryption keys and authentication tokens.
- Service availability, user trust and accurate protective guidance.

## Data flow and trust boundaries

    User/device outside platform trust boundary
        │  Explicit consent + structured report
        ▼
    API boundary — authenticate/authorise in a future shared MVP
        │  Validate schema; minimise and normalise; reject unexpected fields
        ▼
    Event service ──► Event database
        │               (Day 1: local SQLite only)
        │ Future: owner-scoped reads
        ▼
    Dashboard / investigation UI  (Day 1: synthetic fixture only)

    Future, isolated flows:
    User-approved evidence → quarantine → validate/scan → protected evidence store
    Indicator → bounded enrichment worker → approved external intelligence service
    Incident → assistance service → user-controlled action and redacted export

All user reports, embedded URLs, sender labels, metadata and third-party output are untrusted. A reported IP might belong to a web host, relay, proxy or other intermediary. A supplied DNS record, timestamp, caller ID or sender address is not verified identity. A shared entity does not establish a common attacker.

## Abuse cases and controls

Severity is a qualitative design priority, not an observed fraud score. P0 blocks real-data or shared-network deployment; P1 blocks release of the relevant later feature.

| ID | Abuse / failure | Impact | Design control | Day 1 state |
|---|---|---|---|---|
| SEC-01 | Unauthenticated event read/write or guessed event UUID | Cross-user disclosure or forged events | Owner-scoped authenticated API; object-level checks on every read/write; deny by default | P0 open; local-only |
| SEC-02 | Secret or personal information in a URL, text, headers or screenshots | Credential exposure and privacy harm | Allowlisted structured fields; never collect actual OTPs, card numbers, passwords or tokens; strict upload/redaction policy | Partial: URL origin only; free text is not guaranteed redacted |
| SEC-03 | Forged or altered sender, timestamp, IP or provenance | False attribution; misleading guidance | Preserve reported vs derived vs verified separately; UTC ingestion clock; explicit IP role; future append-only corrections and assessment evidence | Partial: typed fields and unverified status |
| SEC-04 | Malformed, oversized or excessive submissions | Resource exhaustion and abuse | Body-size limit, bounded lists and strings, rate limits, quotas, request timeouts | Partial: schema limits; transport limits/rate limits open |
| SEC-05 | SQL injection or unsafe serialization | Event store compromise | Parameterised queries, typed schemas, avoid dynamic query concatenation, least-privileged datastore identity | Partial: local queries parameterised |
| SEC-06 | Malicious URL/content rendered as executable HTML or opened automatically | Browser compromise or exposure | Plain-text rendering, no automatic navigation, no untrusted markup, CSP for hosted UI, avoid external embedded resources | P1: verify dashboard rendering; no actual inspection |
| SEC-07 | URL enrichment reaches internal services (SSRF), follows malicious redirects, leaks user data | Infrastructure compromise or disclosure | No active fetch on ingestion; isolated worker, egress allowlist, validated redirects and DNS/IP checks, timeouts, minimal requests | Closed for current scope; P1 before enrichment |
| SEC-08 | Unencrypted database, backups or storage exposed | Persistent report disclosure | Controlled volumes, encryption at rest and in transit, scoped service identities, backup/restore test, secrets outside repo | P0 open; SQLite is local and not encrypted by app |
| SEC-09 | Evidence replaced, malicious files uploaded, unauthorised download | Loss of integrity, privacy harm, malware | Quarantine, type/size allowlist, scanning, immutable versioned storage, per-object access and integrity checks | P1; uploads disabled |
| SEC-10 | Inappropriate link between unrelated users or events | Misleading fraud claims | Owner/case isolation by default, evidence-backed relationship hypotheses and confidence, human correction | P1; no correlation yet |
| SEC-11 | Prompt injection or fabricated protective advice | Harmful guidance or external disclosure | Treat reports as data; constrain tool permissions, evidence-backed responses, approvals for sensitive actions | P1; AI assistance disabled |
| SEC-12 | Sensitive fields leaked through logs, errors, analytics or exports | Secondary data disclosure | Never log request bodies or secrets; safe errors; minimised receipts, audit access; authorised redacted export | Partial: generic validation error; full logging policy open |
| SEC-13 | Lost user consent or deletion request ignored | Loss of user control | Explicit purpose, consent version/time, documented retention and purge, accessible deletion request, backup expiry | P0 open; local consent flag only |
| SEC-14 | Third-party SDK or package compromise | Code execution or supply-chain exposure | Review direct dependencies, lockfiles, automated dependency scans, no unnecessary plugins, secret scanning; pin CI permissions | P0/P1 open |

## Security invariants

1. Data from one account cannot be viewed, linked or exported by another by guessing IDs.
2. Secrets are not requested or retained as evidence; recording that an OTP was shared is not recording its value.
3. Missing metadata remains null/unknown. Source role and provenance travel with each observation.
4. Ingestion performs no external request; later enrichers are isolated and consent-aware.
5. User actions (bank contact, account protection, formal reporting) are not triggered automatically.
6. A displayed finding has evidence and uncertainty; no fabricated risk score, incident, attacker or identity.

## Residual risk and release decision

Even after validation, a manually written summary can still contain secrets and a supplied sender may be spoofed. Day 1 does not provide authentication, verified provenance, consent history, robust secret scanning, deletion or encryption at the application layer. Restrict server binding to localhost and use synthetic events only. Real-data/shared deployment requires the P0 verification gates in the backlog and a documented owner review.
