# CE-14 — Advanced FraudGraph correlation (conventional)

## Purpose

Reconstruct reviewable multi-stage paths through reported events, using the
existing CE-04 exact cross-channel relationships as evidence and CE-10/13
findings as context. A graph is not a verified attack chain: neither a direct
match nor an ordered path identifies a common attacker or proves fraud.
No model, external lookup, new linking keys, risk probability, or automatic
protective action is introduced.

```text
UEM → detection → intelligence enrichment → direct candidate relationships
                           → AttackSense hypotheses
                           → FraudGraph (reported timeline + review paths)
                           → existing candidate incident reconciliation
                           → persisted assessment + dashboard
```

## Evidence model

Every selected synthetic event becomes a node with its ID, source channel,
reported occurrence time, observed stage/cue types with original field paths,
and its AttackSense hypothesis IDs. Stages are observation labels (website
reported, link reported, sensitive request, payment request, install request,
reported disclosure, transaction status, etc.), not inferred adversary
lifecycle stages. Neutral events remain channel reports.

The existing direct relationship is still an exact shared normalized origin,
phone or email between **different channels** within 30 minutes. Shared
organization, merchant, domain-only, IP/port, taxonomy references, or timing
alone cannot create a relationship. All direct edges remain available in
the existing assessment. FraudGraph duplicates only evidence field paths,
kinds and event IDs, never raw identifier values.

### Components and review diagnostics

- A candidate component groups the same existing direct edges as CE-01/04.
  Incident reconciliation now consumes these components; paths and time
  context never change membership, priority, lifecycle, alert or recovery.
- Component timeline is sorted by reported occurrence time, not ingestion order.
- Direct edge count and non-direct pair count distinguish actual matches from
  indirect membership. Non-direct pairs are not new edges.
- Bridge reports are articulation nodes: removing such a report separates
  the remaining component, which is a review cue, not evidence of compromise.
- Equal-time edges remain direct matches but cannot be ordered in a review
  path. Components spanning more than 60 minutes are flagged for review.

### Chronological review paths

A path includes two to six **strictly increasingly timed** reports, overall
span at most 60 minutes, and a direct existing relationship at every adjacent
hop. At least one report must contain a reported sensitive request, sensitive
disclosure or installation request. This is an attention cue, not proof of
fraud. All hop evidence identifies the existing match kinds and both original
field paths, plus the reported time gap. Never infer a shortcut edge.

For bounded deterministic selection, dynamic programming retains a best
representative per (endpoint, attention present) for each length/start.
Ranking favors more reports, distinct channels and attention reports, then
shorter span and deterministic event order. It is **not exhaustive** and
ranks review paths, not risk. For each component, up to eight representatives
with new direct hops are shown in that order; the number of redundant or
undisplayed representatives is recorded. An empty path list does not establish
safety. Work is bounded by the existing 50-event selection limit.

### Unlinked observations

A transaction without a direct matching record stays outside all components.
Up to five preceding non-transaction attention reports within 30 minutes may
be displayed **only as reported time context**. They are not hops, edges,
incident membership, proof of payment authorization/unauthorized payment, or
financial loss. Other isolated observations remain separate.

## Integrated demonstration

The six fictional car-rental reports produce five connected observations and
one separate transaction, seven direct edges, three non-direct pairs, and
SMS as a bridge report. Two representative paths are:

- Website → Email → SMS → Notification (exact reported origins).
- Call → SMS → Notification (exact reported phone, then origin).

The arrows describe strictly increasing reported times and direct matches,
not attacker actions. The call does not directly match the website; the
transaction remains separate even though it occurred after the call and SMS.
Existing candidate incident count (one) and protective priority remain
unchanged: verify-first before reported disclosure and protect-now after it.

## API, persistence and UI

`InvestigationAssessment.fraud_graph` is additive, with a versioned graph
snapshot for each new distinct report and local explicit assessment. The
existing atomic workspace snapshot persists it in SQLite and protected
PostgreSQL. GET and idempotent retries return the saved graph. Legacy
snapshots without this field remain readable. The next distinct submission
rebuilds the assessment; no SQL migration or user-supplied graph is required.

Dashboard shows grouped timelines, observed cues, bridge review, bounded
paths, expandable exact match evidence, and separate time-only observations.
Offline replay is generated by the backend. No external network requests
or Android permissions. Android may consume the additive contract; mobile
graph presentation remains deferred.

## Verification and limitations

Tests cover six-event branches, exact hop evidence, observed cues, benign
matches, equal times, long components, bounded dense 50-report graph, weak
context, nearby transactions, deterministic order, persisted retry, owner
isolation, safe client contract and legacy snapshots. Browser acceptance
covers path evidence and mobile layout; protected PostgreSQL acceptance
checks stored graph membership.

This does not create additional heuristic relationships, infer missing attack
steps, or associate transactions without authorized direct evidence. Advanced
identity/financial linkage requires independently verified event metadata and
CE-15 authorized signals. All AI models remain deferred.
