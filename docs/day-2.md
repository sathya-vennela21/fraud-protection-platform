# Day 2 — Deterministic FraudGraph and protective guidance

## Objective

Build the first explainable, cross-channel investigation independently of AI
training and external intelligence feeds. Day 1 UEM v1.0 and persisted event
records do not change. This is a local, explicitly synthetic demonstration,
not a live fraud monitoring service.

    Selected UEM event IDs → SQLite lookup (synthetic fixtures only)
                           → time-ordered observations
                           → direct entity match graph
                           → protective attention rules
                           → evidence-linked guidance

## API and rule contract

`POST /api/v1/investigations/assess` accepts 1–50 distinct event IDs. The caller
must already have these IDs from ingestion. Missing IDs and manual-report IDs
return the same generic 404. Invalid shapes, duplicates and client-supplied
verdicts return 422. The endpoint performs no persistence, enrichment, URL
fetching, account calls, device access, or external requests.

Run the local backend on loopback and submit the six existing examples. Select
the resulting IDs (not the static dashboard IDs) in the request:

```json
{"event_ids": ["<ID returned by POST /api/v1/events>", "<another returned ID>"]}
```

Rules v1.0:

- Sort by reported occurrence time, with event ID as tie-breaker.
- For each **different-channel pair**, within 30 minutes inclusive, create a
  candidate relationship only on at least one exact normalized URL origin,
  phone number or email address. The window is a prototype design choice, not a
  validated fraud threshold. Record both original indicator field paths,
  provenance, roles, event IDs, channels and elapsed seconds.
- Origin is scheme/host/explicit port (paths were discarded on Day 1). Shared
  infrastructure, common origins, spoofed caller IDs and normal customer
  interactions can produce matches. IP, domain-only, merchant, organisation,
  application and temporal proximity alone cannot link records.
- Do not infer transitive edges, create an incident, assign attacker identity,
  or change the stored event. Unlinked observations stay separate.
- Protective attention is distinct from graph links:
  - `protect_now`: explicit reported disclosure of OTP, credentials or card
    details; actionable precaution, conditional on unverified party.
  - `verify_first`: reported request to share an OTP or credentials.
  - `review`: a candidate match or reported mail authentication failure.
  - `insufficient_evidence`: none of the above; not a benign verdict.
- Never infer disclosure from receiving an OTP notification. Never infer
  unauthorized payment from a completed or reported transaction. Mail
  authentication failure can also have benign causes.
- Every displayed warning/guidance refers to its exact supporting event IDs.
  All verdicts remain unverified; priority is not a likelihood score.
- Early predictions examine only the selected observations. The two demo
  windows demonstrate how guidance changes when a later observation is added;
  a production detector needs trusted as-of ingestion/observation cutoffs.

Protective guidance is informed by RBI's [Financial Awareness Messages](https://rbi.org.in/commonperson/images/FAME202426022024.pdf)
and [National Cyber Crime Reporting Portal](https://cybercrime.gov.in/).
Guidance does not make claims about refund, legal liability, payment reversal,
or automatically file a complaint.

## Offline dashboard replay

The actual backend engine generates two snapshots from the six deterministic
Day 1 dashboard events. Reproduce from the repository root with the backend
dependencies installed:

```bash
python dashboard/scripts/regenerate_fixtures.py
python dashboard/scripts/regenerate_investigation.py
```

The new Fraud investigation panel switches between before-disclosure (5
events, 7 direct candidate links, verify-first) and full-window (6 events,
7 links, protect-now). The transaction contains a reported disclosure but no
matching correlation identifier, so its guidance is shown separately. This
is deliberate: we must not invent evidence to make every event appear linked.
The dashboard displays snapshots, **not** a connected live API.

## Tests and next milestones

The test suite covers the two demo windows, deterministic ordering, exact
phone and origin evidence, the inclusive time boundary, same-channel
exclusion, benign/unknown lookalikes, spoofable/shared context, no inferred
transitive links, invalid selections, manual-report exclusion, nonmutation of
persisted Day 1 records and equality of dashboard outputs to the backend
engine. The browser smoke test additionally verifies replay and unlinked
display alongside existing UI behavior.

Before any genuine multi-user deployment: authenticated owner-scoped storage,
authorization for every event and join, consent and retention enforcement,
rate/body-size limits, secure evidence collection, redaction and review.
The existing client-supplied synthetic label is a demo convention, not an
authentication or privacy boundary. Do not expose this local API publicly or
submit real data. No production audit, accuracy, or detection-rate claim.

Next: scoped incident persistence and investigation lifecycle, interactive
guidance/containment and response flows, authenticated Android/API/dashboard
integration, followed by separately reviewed reference enrichment and model
evaluation. Intelligence PRs and model training remain independent.
