# RecoveryBridge — evidence organization and guided recovery

## Scope

RecoveryBridge extends the local connected demo. Its inputs are the Unified Event Model,
candidate incident graph, and the selected report's CyberCopilot responses. It produces an
ordered evidence register, a prioritized recovery checklist, and a reviewable incident summary
and JSON packet. Nothing is sent to a bank, provider, authority, model or external service.

## Demo workflow

1. Start the loopback backend and dashboard using [the connected setup](conventional-integration.md).
2. Create a workspace, replay six fictional reports, and select the Call report.
3. RecoveryBridge organizes the five candidate-group reports in reported occurrence order.
   The separate transaction report is intentionally excluded. Select it independently to review it.
4. Mark the status of each report's suggested supporting material: Not reviewed, Retained
   privately, or Unavailable. This is a user assertion, not receipt or verification of a file.
5. In CyberCopilot, answer Yes to disclosure, then Yes to an unrecognized payment. The
   account-protection and financial-fraud reporting steps become available immediately.
   No proof of unauthorized payment or loss is asserted. Do not wait to gather evidence before
   contacting an affected provider in a real incident.
6. Mark each step Not started, In progress, or Reported done. These values are reversible.
7. Review the draft and use Export synthetic recovery packet to download a local JSON file
   containing structured metadata, candidate edges, latest answers and progress.
   The summary is a fictional working draft, not a completed official complaint.
8. Reconnect to the workspace and select the same report to see the retained progress.

## Contract

- `GET /api/v1/demo/workspaces/{workspace_id}/recovery/{event_id}` builds the view from
  the current workspace snapshot and the selected report's saved assistance history.
- `POST /api/v1/demo/workspaces/{workspace_id}/recovery/{event_id}/updates` accepts a structured
  evidence or step status change, a unique update UUID and expected recovery, workspace and
  assistance revisions. Identical retries are idempotent; stale writes and conflicting IDs
  return 409. Out-of-scope evidence or missing reports return 404. Unknown fields, uploads
  and free text are rejected by the strict schema. Only applicable steps may be updated.
- The append-only bounded local ledger (250 updates per anchor) stores the timestamp and
  change separately from original events, incident state and assistance responses. Current
  view reflects the latest status and current applicable steps. Earlier changes remain in
  the ledger but are not presented as current evidence or exported as a full audit history.
- Evidence entries include original report IDs, occurrence/capture/ingestion times, offset,
  channel-specific source metadata, network observations with original provenance and
  indicator roles, request/disclosure categories, and suggested material. Arbitrary
  report summaries and raw files are not copied. Case-group membership and direct
  candidate links are explicitly unverified; unlinked reports remain separate.
- Recovery progress belongs to the anchor report. The same candidate entry in another
  selected report's recovery view has its own status; no cross-report answer or progress
  inference is made. Correcting an answer changes applicable steps; marking a step done
  never suppresses urgent guidance. A changed context requires a refresh before mutation.

## Safety and limits

Only synthetic demo data. No production authentication, secure evidence vault, file
collection, chain of custody, complaint acknowledgement verification, financial recovery
or real external action is implemented. No real OTPs, credentials, card details or
personal evidence should be entered or exported. The browser download contains fictional
but structured source metadata and must not be confused with a forensic archive.
The India-specific steps refer to [RBI Financial Awareness Messages](https://rbi.org.in/commonperson/images/FAME202426022024.pdf)
and the [National Cyber Crime Reporting Portal](https://cybercrime.gov.in/). Do not promise
refunds or outcomes. The reporting channel is for user-initiated action only.

## Tests

The backend suite checks scoped chronology, exclusion of the unlinked transaction,
conditional guidance, status changes and persistence, rejection of stale updates, scope
violations and invalid inputs, and unchanged original reports. The dashboard connected
smoke checks the five-record register, answer-driven checklist, local packet export and
progress on reconnect. Android retains its existing report submission UI.
