# Data protection contract

## Data classification and handling

| Class | Examples | Prototype rule | Future control |
|---|---|---|---|
| Synthetic | Fictional domains, reserved IP ranges, demo phone numbers | Permitted in local fixture and repository | Clear labelling; never mix with genuine reports |
| Report metadata | Event UUID, channel, time, entry point, app, observation role | Synthetic only today; preserve provenance | Owner-scoped access; UTC; integrity, minimal logging |
| Personal/sensitive context | Phone/email, claimed organisation, transaction context, user-written summary | Synthetic only; pre-sanitise | Collect only required fields; masking in UI and exports; least privilege |
| High-risk secrets | OTP value, passwords, full card or account numbers, PIN, API/session tokens, private keys | Do not collect, log, display, upload or store | Reject or redact prior to submission; tested secret-handling path |
| Evidence | Screenshots, documents, headers, call notes | Not collected on Day 1 | User-reviewed redacted copy, quarantine, scanning, encrypted storage; controlled download |

### Purpose and consent

- Collect signals to help the submitting user investigate and respond to suspected fraud. Do not repurpose identifiable data for marketing, model training or cross-user intelligence by default.
- Show the source/channel, fields collected, purpose and retention period before confirmation. Device permissions should be just-in-time, narrowly scoped, optional and separately revocable. Manual input remains available.
- Future collection records must include owner scope, purpose, consent/version, grant timestamp and revocation state. The Day 1 true-only consent flag is a schema gate, not a complete consent UI or record.
- Do not require accessibility privileges, broad SMS/call logs or notification access as a condition of using basic manual reporting.
- Third-party enrichment and AI must receive only the minimum allowed information; prefer local inference or synthetic data, and obtain a separate opt-in when sending personal data outside the platform. Do not send raw evidence to hosted LLMs by default.

### Minimise before storage

URLs: preserve only scheme, host and explicit port in Day 1; reject userinfo, discard path/query/fragment. This reduces leakage but sacrifices exact-path evidence; future exact URLs require a specific secure evidence workflow. No clicks or external retrieval on ingest.

Network: record IP/port only if actually supplied or collected in a future authorised workflow, with role, protocol, observed time and provenance. Never invent metadata, geolocate users by default, or interpret a relay/hosting IP as attacker identity.

Messages and calls: sanitised report context instead of original message body/audio; flag the requested action or shared-information type, never secret values. No call recording on Day 1. Mask display where full identifiers are not needed; preservation of full observed indicators must have a justified protected workflow.

Financial: amount in minor units, currency, merchant and masked reference only; no card number, bank credentials or payment authorisation. Do not ask users to retry a suspicious payment.

### Access and isolation (planned)

- Authenticate with Supabase Auth or equivalent verified identity. Derive owner from server-validated credentials, never a client-supplied owner ID.
- Store owner scope on every event, case, evidence item, export and assessment. Enforce service-layer ownership and database row-level policies; test cross-account negative cases (including indirect joins and search).
- User: read and manage their own reports. Service identities: least-privileged, scoped to workload. Support roles: no default bulk access; time-bound audited access only under a defined review process.
- Short-lived sessions and object URLs; no public evidence bucket; no service-role credentials in Android or browser bundle. Require TLS non-local, encrypted storage and private backups.

### Proposed retention policy (requires product-owner approval)

| Record | Initial policy proposal | Notes |
|---|---|---|
| Unlinked event | 30 days | Extend only with explicit user action and documented purpose |
| User-created incident/evidence | 90 days after closure | User controls earlier deletion/export; document exceptions |
| Security audit metadata | 90 days | No raw report contents; separate access |
| Quarantine/rejected uploads | Maximum 24 hours | Shorter where safe; failed content never returned to user |
| Backups | Maximum 30 days | Deleted records must age out and not be resurrected |

These are proposed engineering defaults, not legal requirements or current enforcement. Final policy needs approval and review for the intended deployment jurisdiction and storage providers.

User deletion must remove report content, evidence, derivatives, search indexes and pending jobs, or record a justified hold with independent access restrictions. Recalculate links without the deleted event; preserve only minimal permitted audit metadata. Test backup restore behavior against deletion markers. Provide clear status and confirmation of completion, not just a UI hide.

### Logs and exports

Log request ID, endpoint template, result code, latency and non-sensitive audit metadata. No request/response bodies, raw URLs, tokens or submitted text. Review error tracking and third-party analytics. Exports are user-initiated, redacted previews; do not publish evidence or send formal complaints automatically.
