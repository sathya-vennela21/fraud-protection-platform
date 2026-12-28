# CE-10 — Conventional Detection Engine

## Scope

Detects reported risk/context cues in the six fictional UEM v1.0 channels,
without AI, network access or changing the UEM. This is not a classifier of
real fraud, and none of the observations constitutes verified attacker identity.
The input remains an authorized synthetic report accepted by the existing
workspace API or an explicitly selected local synthetic event.

```
Validated UEM report → normalization → event-level detection v1.0
  → existing FraudGraph exact-match correlation → incident + protective guidance
  → atomic workspace snapshot and alert updates → dashboard
```

The detector consumes only normalized fields: declared request/disclosure type,
minimized URL origins, reported mail authentication and sender/reply-to metadata,
and transaction status. It does not parse the free-text summary or collect raw
content, call audio, credentials, OTP values, screenshots or additional device
permissions. No DNS, domain lookup, URL visit, redirect resolution, reputation
lookup or external service is performed.

## Rules and their evidence

| Rule | Level | Evidence |
|---|---|---|
| Reported OTP/credential request | Verify first | context.requested_action |
| Reported OTP/credential/card-detail disclosure | Protect now | context.sensitive_info_shared (type only) |
| Reported SPF/DKIM/DMARC failure | Review | Only the failed source fields |
| Reported sender/reply-to domain difference | Review | source.sender_email and source.reply_to |
| HTTP, IP-literal host, encoded IDN, non-default port | Review | The exact minimized source.url, source.links[index], or source.link |
| Link reported in a message/notification | Context | Link field(s) observed |
| Payment request | Context | context.requested_action |
| App installation request | Review | context.requested_action |
| Reported transaction status | Context | source.status |

All findings identify original field paths and whether the finding is a
reported fact or derived from reported data. No raw source values are repeated
in the finding. Reports of legitimate payment, shared infrastructure, IDNs,
non-default ports, different reply-to domains and normal authentication
can be benign. An absent or unknown observation is not a negative finding.
A reported transaction status or a notification is not verified unauthorized
payment or disclosure. An event result with no review/verify/protect cues is
`insufficient_evidence`, never a safe verdict. The per-event priority is the
maximum rule level (context alone is insufficient evidence); it is not a
calibrated probability or risk score.

## API and persistence

The existing investigation assessment now has an additive
`detection_results` array, ordered by reported occurrence time and event ID.
One EventDetection object per assessed report contains:

- event ID and channel
- detector version, synthetic mode and explicitly unverified verdict
- event-level priority
- findings with stable code, level, evidence field paths, basis and explanation
- checks that were not assessed, including unavailable source observations

See local `POST /api/v1/investigations/assess` and both local/protected
`POST /api/v1/demo/workspaces/{id}/events` and workspace reads.
Results are computed by the server before correlation and persisted within the
existing atomic workspace snapshot for SQLite or PostgreSQL. No SQL schema
change is needed. User-supplied findings are still invalid; protected mode still
requires the scoped demo token. Repeated submissions return the original
snapshot; original reports and their Day 1 reserved fields remain unchanged.

Saved pre-CE-10 snapshots can be read: their new field defaults to an empty
array ("not yet evaluated"). The next successful distinct event submission
recomputes the entire bounded assessment; no silent background migration or
historical notification generation occurs.

## Integration policy

The existing workspace protective signals and CE-05 alerts consume only
the three previously supported rules (sensitive request, reported disclosure,
mail authentication anomaly). New review/context findings are shown at the
report level in the dashboard and available to future intelligence/scenario
work. They intentionally do not alter graph matching, candidate membership,
priority, alerts or automatically take protective actions. Exact matching
continues to require cross-channel shared normalized origin, phone or email.

The demo still has six reports, seven direct edges, one candidate incident,
and a separate transaction observation. The new event-level protect-now finding
on the transaction does not associate it with the candidate incident.

## Verification

The backend suite tests all channels, source-field references, missing data,
negative/benign lookalikes, privacy, deterministic output, old snapshots,
strict synthetic-only input, automatic persistence, retry and alert regression.
The PostgreSQL test checks persistence and six event results; browser acceptance
checks the visible findings and five-/six-report replay. Regenerate offline
dashboard fixtures using `python dashboard/scripts/regenerate_investigation.py`.

Deferred: CE-11 approved and versioned intelligence intake, CE-12 enrichment,
CE-13 AttackSense hypotheses and CVE/TTP applicability, advanced correlation,
raw message/OCR inspection with explicit consent, real-data security and
validation, and all AI training. This milestone does not claim these are built.
