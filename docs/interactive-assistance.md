# Interactive CyberCopilot and adaptive ThreatGuard (prototype)

This milestone adds a deterministic, report-scoped question and answer workflow to the connected conventional demo. It does not train, call or require an AI model. All input remains synthetic and local-only.

## Try it

1. Follow [the connected setup](conventional-integration.md), running the backend on loopback and the dashboard through its fixed local proxy.
2. Create a workspace, replay the six fictional reports and select the Call report.
3. Answer Yes to the question about sensitive information disclosure. ThreatGuard immediately recommends protective steps, without requesting the secret itself.
4. Answer Yes to the question about an unrecognized payment related to this interaction. The assistant recommends recovery review; this is a user report, not verified transaction fraud.
5. Answer the remaining questions about ongoing contact and whether the affected provider has been contacted. Guidance changes accordingly.
6. Review or correct earlier answers, switch reports, or reconnect to the same workspace. Answers are stored per selected report, not transferred to other reports.

## Contract and boundaries

- GET `/api/v1/demo/workspaces/{workspace_id}/assistance/{event_id}` returns the current question, latest answers, precautionary priority, reported stage, observation notes and evidence-linked action suggestions.
- POST to the same path plus `/answers` accepts a UUID answer identifier, question identifier, one of yes/no/unsure, and expected revision. Duplicate identical submissions are idempotent; stale or conflicting writes return 409. Only the pending question or an earlier answered question can be answered.
- SQLite stores a separate, bounded answer history (30 records per report). The latest answer recalculates guidance; earlier records are retained. Original reports, correlation edges and incident status are not rewritten by the assistant. Conflicting original disclosure and later denial retain precautionary guidance.
- Candidate incident IDs identify context only, not attribution or evidence inherited from other reports. A transaction observation alone is not proof of loss, authorization status or fraud.
- All external actions remain user-controlled. No payment blocking, call interception, notification delivery, bank contact, evidence upload or complaint filing occurs. Android's existing debug submission does not yet expose this assistant UI.
- Workspace identifiers are not authentication. Use only fictional, sanitized records; do not expose the service publicly or enter secret values. Actual recovery and evidence handling require a subsequent security and privacy milestone.

Protective guidance references: [RBI Financial Awareness Messages](https://rbi.org.in/commonperson/images/FAME202426022024.pdf) and [National Cyber Crime Reporting Portal](https://cybercrime.gov.in/).

## Verification

Backend tests cover sequencing, urgency, reported payment, revisions, idempotency, corrections, isolation and rejection of invalid inputs. Dashboard connected smoke covers answer-driven guidance in the live loopback workspace, reconnect and completion. The OpenAPI contract includes both endpoints.

Next milestone: RecoveryBridge, a user-reviewed evidence-readiness and complaint-draft workflow, with explicit provenance and no automatic submission.
