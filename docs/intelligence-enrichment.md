# CE-12 — Event Intelligence Enrichment

## Purpose and boundary

Connect CE-10 evidence-linked report findings to CE-11's reviewed catalog during
the existing synthetic investigation workflow. A reference is context for
review, not an attack hypothesis, event label, probability, attacker identity,
or verified fraud. CE-13 will own attack hypothesis/applicability logic; CE-14
will own stronger correlation. The event model, graph, priority calculation,
candidate grouping, ThreatGuard delivery, and assistance policy are unchanged.

```text
Validated synthetic report → normalization → CE-10 detection
                                      ↓
                          CE-12 reference enrichment ← read-only CE-11 catalog
                                      ↓
                  Existing CE-04 graph / incident / protective guidance
                                      ↓
                      persisted workspace + dashboard references
```

## Deterministic evidence/reference rules (v1.0)

| Report evidence | Candidate reference | Interpretation |
|---|---|---|
| Detector sensitive_request (any channel) | SE-03 | Reported sensitive-information request, legitimacy unverified |
| sensitive_request in call, SMS, email or notification | ATT&CK Enterprise T1566, CAPEC-98 | Broad phishing taxonomy reference for review, not technique attribution |
| Detector reported_install_request | SE-08 | Reported installation request; no inferred remote access |
| Exact normalized URL domain or reported sender/reply-to domain equals approved reserved .invalid catalog value | DEMO-IOC-01/02 | Exact synthetic example match only |

Each candidate carries the event ID and channel, original evidence field paths,
detector finding codes when applicable, rationale, reference kind/basis and
lookup status. A usable catalog record supplies its name; unavailable/stale
sources or absent IDs supply no name or fabricated data. A link alone, mail
authentication failure alone, or disclosure alone does not imply phishing.
No inference of urgency, deception, attacker identity, or malicious content
from a claimed organization, sender identity, URL, phone number or port.
No raw message parsing, IP reputation, DNS, URL fetches, model inference, external
lookup, or attack-pattern verdict. No suffix, fuzzy, or transitive domain match.

CVE applicability is explicitly not assessed: a website, mobile package name,
IP or user report is not an affected-product/version/exploit measurement. A KEV
entry cannot establish that a vulnerability was exploited. The catalog source
inventory still includes KEV, Mobile ATT&CK and fictional scenarios; no
automatic CVE association, mobile technique or scenario matching is performed.

## API and persistence

An additive `intelligence_enrichment` field in InvestigationAssessment is
returned by the local selection endpoint and persisted by the connected
workspace pipeline for both SQLite and protected PostgreSQL. It contains

- reviewed source status and catalog availability at assessment time;
- publisher, source mode, version, upstream release, last successful check,
  last attempt, source/terms URLs, record count, payload/projection SHA-256
  and publisher licence (where a valid snapshot exists);
- a separate event-intelligence result per assessed report; exact synthetic
  indicator-check status and evidence-linked review references;
- explicit verdict and scope limitations.

The catalog is read once per assessment in one bounded, read-only SQLite
transaction (`mode=ro`, query-only; no payload refresh or creation).
Missing/unreadable/oversized catalogs degrade gracefully; invalid sources are
excluded independently. Current/reviewed sources are allowed, stale, failed,
missing and invalid sources are not. The operator-provisioned catalog is a
trusted local reference artifact; checksums detect inconsistent projections,
not publisher signatures or authorization of arbitrary database files.

A GET or submission retry does not re-interpret saved results. New distinct
event submissions recompute the assessment using the then-current catalog.
Legacy saved snapshots and the offline dashboard replay have a null
enrichment field; the UI explicitly says no catalog was used. On-screen source
freshness is historical at the assessment timestamp, not continuously live.
No user can supply the catalog location, references, findings or verdicts.

## Provision the runtime

From `backend/`, in a local developer environment:

```shell
# Curated/synthetic-only demo catalog (no external network)
python -m app.intelligence refresh
# Or explicitly ingest the four live official reference sources:
python -m app.intelligence refresh --live
python -m app.intelligence status
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

By default the backend reads `data/intelligence/catalog.sqlite3`. Operators
may set `FRAUD_INTELLIGENCE_DB` to a trusted, provisioned local catalog path
(e.g. the validated CE-11 `intelligence-catalog` Actions artifact extracted
to a restricted directory; do not open untrusted database files). Apply the
same configuration when using protected PostgreSQL mode. The reference catalog
is separate from user workspace/event databases and contains no user reports.
The API process never refreshes feeds: schedule the CE-11 CLI against a
persistent path or transfer a reviewed CI artifact. A later distinct report
reads the new version without restarting the backend. Re-review local curated
definitions at their expiry; don't silently reset their review date.

The dashboard displays per-report intelligence, source status, hashes and
licences under Event intelligence enrichment. It sends no additional network
requests and creates no clickable external URLs. Android may continue using
the existing additive workspace contract; dedicated mobile intelligence UI
is deferred.

## Verification

Backend tests cover exact joins and evidence, benign/unknown cues, synthetic
domain lookalikes, stale and failed source gating, missing/corrupt catalogs,
read-only access, no network, idempotency, legacy snapshots, explicit-selection
API, request injection rejection, and unchanged correlation/priority/action
outputs. Protected PostgreSQL and connected browser CI tests exercise a
locally seeded curated catalog and unavailable publisher references.

A live four-publisher refresh followed by a six-report SQLite API replay on
2026-12-29 IST produced a ready catalog; call and SMS each received the
available SE-03, T1566 and CAPEC-98 reference context. Core output remains
six reports, seven direct candidate edges, one candidate incident with its
separate transaction, protect-now attention and persisted assessment.
No actual fraud, real-world indicator/incident corpus, CVE applicability,
remote mitigation or AI model validation is claimed.
