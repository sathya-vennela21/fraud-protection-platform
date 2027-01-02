# CE-15 — Reviewed source intake (synthetic rehearsal)

This milestone introduces a consent-gated, structured **metadata intake** front
door to the integrated prototype. It is not live device monitoring, verified
source attribution or a real-user launch. The protected PostgreSQL workspace
is still a local demonstration, with the same owner checks as the other APIs.

## Flow

1. A client constructs a bounded fictional metadata draft for a single channel.
   The client attests `fictional_only: true`; it does not grant storage consent.
2. `POST /api/v1/demo/workspaces/{workspace_id}/intake/preview` checks workspace
   access, validates fields, minimizes URLs to origins, normalizes timestamps
   for preview, and derives the indicators that would be stored. No database
   write, permanent event ID, investigation, alert or external request occurs.
3. The user reviews the returned draft and can discard it. The preview token
   is a 10-minute HMAC review binding for workspace, submission ID, normalized
   content, purpose and expiry. It is not an authentication token, proof of
   human consent, or proof of source authenticity. It is process-local and
   expires on restart; this prototype uses a single application process.
4. `POST /api/v1/demo/workspaces/{workspace_id}/intake/confirm` receives the
   **returned draft**, `preview_token`, and the explicit boolean
   `consent_to_store_and_assess: true`. A modified or expired review returns
   409. Confirmation enters the same owner-scoped transactional repository as
   legacy fictional submissions. The existing detection, intelligence,
   AttackSense, FraudGraph, incident reconciliation, ThreatGuard and assistance
   contracts operate on the resulting event. Exact confirmed retries use the
   submission ledger; a reused ID with different content or provenance fails.
   On expiry or restart, re-preview the same draft and submission ID to retry.

## Metadata contract

| Channel | Structured fields (where known) |
|---|---|
| Web | HTTP(S) origin, application, entry point |
| SMS | Fictional sender number/ID, URL origins, inbox entry point |
| Call | Fictional E.164 number, reported direction, duration |
| Email | Fictional sender/reply-to, link origins, reported SPF/DKIM/DMARC outcomes |
| Notification | Fictional app package, optional link origin |
| Transaction | Demo merchant, bounded amount in minor units, currency, reported status, fixed masked demo reference |

All channels preserve reported occurrence time and original offset, optional
capture time, server ingestion time, user-reported entry point/application,
and optional network observations (literal IP, port, protocol, role,
observation time and supplied provenance). Missing information stays absent;
no IP lookup or invented caller/sender address. Client metadata and mail
authentication results are **reported**, not independently verified.

Stored `event.context.intake` records version, reviewed-metadata method,
reported client, reported source method and the synthetic storage/assessment
consent scope. Older records omit this field; the legacy submission API
cannot set it. SQLite snapshots and PostgreSQL JSONB context preserve it
without a migration. The source method may be manual metadata, a user-supplied
structured metadata export, or a built-in fixture; this labels the input,
not an attestation that an integration or export was authenticated.

### Example draft (fictional)

```json
{
  "submission_id": "8aef1db8-7ddc-4f10-8e8a-97219e0705f5",
  "fictional_only": true,
  "client": "structured_api",
  "source_method": "manual_metadata",
  "source": {
    "channel": "email",
    "entry_point": "email_inbox",
    "sender_email": "support@rental.example",
    "links": ["https://rental.example"],
    "spf": "fail"
  },
  "occurred_at": "2026-12-20T10:03:00+05:30",
  "captured_at": "2026-12-20T10:04:00+05:30",
  "network": [{
    "ip": "2001:db8::5",
    "port": 25,
    "role": "mail_relay",
    "protocol": "smtp",
    "origin": "supplied_header"
  }],
  "context": {"requested_action": "share_otp"}
}
```

Use the returned `draft` and `preview_token` in confirmation, with the explicit
consent flag. The normal protected-mode bearer header is required for both
calls in protected mode.

## Clients

- Dashboard: create a new workspace, choose a built-in channel under **Review
  one fictional source report**, attest fictional metadata, preview, then
  confirm. The event detail panel shows intake provenance. The six-report
  replay is unchanged; use a separate workspace for it to avoid duplicates.
- Android debug: choose a channel and attest fictional data, enter the existing
  workspace ID and optional protected token, use **Preview built-in fictional
  example**, review the normalized metadata, then confirm. Only fixed samples
  are transmitted. Edited drafts remain local; no extra permissions, automatic
  collection, attachments, or actual SMS/call/email access. New reviewed samples
  use distinct stable submission IDs; use a new workspace rather than mixing
  with old Android samples. The Android emulator acceptance test exercises the
  review/confirm flow; ordinary GitHub CI assembles and tests the APK.
- Structured API: accepts bounded fictional manual metadata and metadata copied
  from a synthetic export, not raw export files, message text or MIME parsing.

## Validation and remaining production gates

The new routes reject unknown fields, free-text summaries, message IDs, live
domains/phone numbers/IPs in supported identifier slots, non-demo labels, full
payment references, false/non-boolean consent, forged review metadata and
cross-workspace review reuse. Reserved test domains, documentation IP ranges
and fictional NANP 555-01xx numbers make rehearsals safer. This is a narrow
fixture gate, **not** a general-purpose secret scanner or data loss prevention
system. Do not submit real data through any route, including preview.
URL paths/queries are discarded on validation but must never contain live
secrets in submitted requests.

Before real-world intake: real user identity and production-grade scoped consent/revocation,
authenticated source connectors or OS-permitted opt-in capture, production retention/
deletion and database encryption, privacy threat modelling and release validation remain
mandatory. No broad SMS/call log access, background interception, network
scanning, external requests or AI model training is introduced.

CE-16 now provides local connected-workspace [intake withdrawal and retention/deletion](workspace-privacy.md). These controls do not authorize actual device or account access.
