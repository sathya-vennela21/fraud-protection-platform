# Secure evidence collection design (future)

Status: architecture only. Day 1 has no file upload endpoint or evidence store.

## Lifecycle

    User selects an artifact voluntarily
        ↓
    Preview / redact / explicitly approve purpose
        ↓
    Authenticated, case-scoped upload into private quarantine
        ↓
    Size/type checks, content sniffing, safe scanning
        ├── rejected → audit reason; purge quarantine
        ↓ accepted
    Calculate SHA-256 of exact accepted bytes
        ↓
    Encrypted, immutable/versioned private object + evidence manifest
        ↓
    Authorised investigator UI reads redacted derivative
        ↓
    User-approved export / expiry / deletion

Treat every uploaded item as malicious. Do not open documents, execute macros or load file links server-side. Do not accept executable files or archives in MVP. Proposed initial allowlist: redacted PNG/JPEG and plain UTF-8 text (maximum 5 MiB per artifact). Limit decoded image dimensions, storage quota and upload rate; generate storage keys server-side, strip filename and display metadata. Verify type independently of client MIME. Run scanning in a bounded isolated worker; if scanning is unavailable or inconclusive, do not release the artifact.

A hash verifies byte consistency, not authenticity, ownership, truth or the date an artifact was originally created. A user-redacted copy is not an untouched original; record transformation and its provenance. Do not ask users to upload originals containing secrets. If a later design needs restricted original evidence, that requires a separate authorisation, policy and review.

## Proposed evidence manifest

| Field | Purpose |
|---|---|
| evidence_id / version_id | Server-generated IDs; version cannot be overwritten |
| owner_id / case_id | Server-derived scope and authorised case; no cross-case lookup by client ID |
| originating_event_id | Optional same-owner UEM event reference |
| artifact_type / classification | Image or text; policy and display rules |
| storage_key | Server-generated opaque identifier, never a public URL |
| byte_length / content_type | Validated accepted bytes and detected type |
| sha256 | Hash of exact accepted bytes |
| captured_at / received_at | Reported capture time (optional) and authoritative server receipt |
| collection_method / uploader_ref | Source and authenticated scope; avoid unnecessary device tracking |
| parent_version_id / transformation | Redaction or derivative provenance when applicable |
| validation_state | pending / accepted / rejected; scanner result and safe reason code |
| consent_ref / retention_until | Purpose and approved deletion/expiry policy |
| verification_status | unverified unless specifically verified; do not infer authenticity |

Event ingestion may reference a manifest only after acceptance and ownership checks. Never embed file bytes, storage keys or private download URLs in the UEM response. Keep investigation assessments in separate versioned records with evidence IDs and their supporting field paths.

## Integrity and chain of custody

Each upload, validation decision, transformation, download/export, access denial and deletion must produce a minimal append-only audit event with event ID, actor/service principal, action, timestamp, evidence/version ID and outcome. Restrict audit writers/readers separately. A derivative has its own hash and refers to its parent. Recompute hash on controlled retrieval/export and fail safely if mismatched. Revisions append; do not overwrite the accepted bytes. Immutability is constrained by authorised deletion requirements.

## Access and export

Never serve user-supplied HTML or previews with executable content. Use safe response MIME, attachment disposition and short-lived, scoped downloads after object ownership verification. Prefer server-generated redacted thumbnails; strip metadata such as EXIF. Preview exports before user-controlled disclosure. Include source and time distinctions and describe recorded observations rather than claiming guilt or verified attribution.

## Acceptance tests before enabling evidence

- Missing authentication or another owner's event/evidence reference is denied.
- Oversized, mismatched type, executable/archives, malicious image, unsafe filename and scan unavailable are rejected or remain quarantined.
- Accepted bytes hash consistently; one-byte modification fails verification; redacted derivative has independent hash and parent link.
- Private object not directly accessible; expired URL denied; download and deletion audited.
- Removal covers object, derivatives, quarantine and pending jobs; backup retention follows approved policy.
- Test files contain synthetic information and no real secrets.
