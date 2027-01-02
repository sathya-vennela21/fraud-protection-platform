# CE-13 — AttackSense (conventional)

AttackSense adds explainable, evidence-backed **unverified review hypotheses** to
the existing synthetic workspace assessment. It does not establish fraud,
identify a perpetrator, score an event, create candidate links, change incident
membership, alter protective advice/alerts or execute a security action.
No AI, model training, live indicator queries, offensive testing or external
requests are involved.

## Pipeline

```text
Authorized synthetic event → UEM and normalization → CE-10 findings
                        → CE-12 intelligence reference joins
                        → existing CE-04 direct candidate relationships
                        → CE-13 AttackSense (review hypotheses and CVE gate)
                        → existing workspace persistence and dashboard
```

## Project-authored review rules

| Input | Output | Interpretation |
|---|---|---|
| Reported sensitive request in call, SMS, email or notification | possible_social_engineering | Suspected, unverified; legitimate or misreported request remains possible |
| Reported sensitive request in other channel | sensitive_request_review | Review only; legitimate authentication may explain this |
| Reported install request | installation_request_review | Review only; no actual installation, malware or remote-access assumption |
| Reported sensitive disclosure | reported_sensitive_disclosure | Separate account-exposure review, not proof of unauthorized payment or attribution |

A website/link, mail authentication anomaly, app package, transaction status,
payment request, IP/port or claimed organization alone cannot generate these
hypotheses. No hypothesis is not a safety verdict. A hypothesis references
the anchor event's ID, channel, reported occurrence time, finding code, basis,
original evidence paths, rationale, alternative explanations and verification
needed. No raw identifier values are repeated.

A possible-social-engineering hypothesis receives direct support only from
an **existing exact cross-channel candidate link** to another communication
report containing a reported sensitive request. Support records include the
related event's evidence, matched kinds, original matching field paths and
reported time gap. No graph traversal or new edges. Up to five directly linked
reports are included per anchor; additional count is visible. These are
related reports, not independent corroboration or a confirmed attacker.
Installation/disclosure review remains event-local.

## Taxonomy and source provenance

Use only the CE-12 references for the same event and finding:
SE-03 for sensitive requests, SE-08 for installation requests, and broad
Enterprise ATT&CK T1566 / CAPEC-98 for suspected communication-channel
social engineering. Available references are labelled **candidate reference,
unverified applicability**. Unavailable/stale/not-found references have no
asserted names. The existing CE-12 source snapshot preserves publisher,
freshness, version, hashes and terms. The offline replay can generate hypotheses
but has no evaluated reference catalog. No ATT&CK subtechniques, stages or
CVEs are inferred from an observed channel or a taxonomy label.

### CVE applicability gate

The result records KEV source status at assessment, missing prerequisites,
and an explicit empty candidate CVE list. The current UEM does not contain
verified affected product/version or independent exploit evidence; the KEV
projection is a subset of CVEs, not authoritative version applicability
criteria. Consequently CVE applicability is **not assessable** even when
KEV is current. A future vulnerability review workflow requires verified
asset/product/version, authoritative affected-version criteria, and independent
applicability or exploitation evidence; never label a CVE from a link, IP,
package name or merchant. No fabricated positive CVE matches.

## API and UI

`InvestigationAssessment.attack_sense` is additive. On each new distinct
submission (SQLite or protected PostgreSQL) or local explicit assessment,
the service evaluates already normalized selected synthetic observations.
GET/retry returns the saved as-of assessment; new distinct reports recompute
it. Legacy saved records lacking the field deserialize with null; regenerated
offline replay uses actual AttackSense outputs. No new request parameters or
user-supplied hypotheses are accepted. No database migrations.

The dashboard exposes review states, report evidence, direct support, candidate
reference availability, alternatives, missing CVE evidence and limitations.
No new external network requests. Android can consume the additive workspace
contract; dedicated mobile presentation is deferred.

## Verification

Positive/negative and integration tests cover the six-event replay, early
prevention, exact existing direct links, no transitive support, time-window and
support-display bounds, weak/benign observations, missing/stale catalog,
no raw identifier duplication, CVE gating despite current KEV, persisted retry,
legacy snapshots, injection rejection, and offline/no-network behavior.
Connected dashboard and protected PostgreSQL acceptance verify the same
deterministic hypotheses using first-party curated references.

A live four-publisher catalog refresh and actual six-report SQLite API
replay on 2026-12-29 IST produced two suspected unverified communication
hypotheses (call and SMS), direct phone-link support between these two reports,
and a separate reported-disclosure review on the transaction. Call/SMS
resolved candidate SE-03, T1566 and CAPEC-98. KEV current, no applicable
CVE assigned. Existing seven links, one candidate incident, separate
transaction and protect-now attention unchanged.

Future: CE-14 advanced correlation, authorized evidence ingestion, full CVE
coverage and version applicability assessment, verified incident data, and
real-world validation. AI training stays deferred.
