# CE-16 — Connected workspace privacy lifecycle

The prototype remains fictional-only and loopback-bound. This milestone adds
privacy controls to **connected workspaces**, not a production identity,
key-management, monitoring or compliance system.

## Lifecycle

- New workspaces have a server-issued **30-day retention deadline** measured
  from policy establishment (not event occurrence). Migration gives old demo
  workspaces a new policy starting at migration time, not a guessed creation date.
- Protected mode uses the existing operator-issued bearer credentials and
  transaction-local PostgreSQL owner isolation. SQLite is an unauthenticated
  local rehearsal and must never handle real reports or be exposed publicly.
- The workspace owner can withdraw **future intake consent** once, including
  legacy fixture submissions and CE-15 preview/confirmation. Pending previews
  cannot override withdrawal: the final submission checks under the workspace
  write lock. Existing saved reports, investigation and explicit recovery review
  remain accessible until expiry/deletion. A new workspace is required to start
  intake again. This is not device permission revocation or deletion by itself.
- The deadline may be shortened to one or seven days from now; it cannot be
  extended. At expiry all ordinary connected workspace payload reads and writes
  return 410, even if maintenance is delayed. Privacy metadata remains available
  until purge, and the owner can also explicitly delete an expired workspace.
- A best-effort sweep every 60 seconds while the backend is running removes up
  to 50 expired workspaces per owner per cycle; it rechecks expiry under the
  same write lock as report submission. In protected mode it covers owners
  configured in the operator token file. Rotate tokens without removing the last
  owner mapping before purging that owner's workspaces. No background cleanup
  while the service is stopped. An operator must handle failed sweeps and
  retired owner scopes; deadline access blocking does not depend on the sweep.
- Explicit deletion requires the exact workspace UUID, boolean confirmation,
  current report/incident revision and current privacy revision. In one
  transaction remove the connected snapshot, submission ledger, assistance,
  recovery, alert feed, privacy policy and audit. PostgreSQL also removes
  membership and owned normalized event/network/indicator rows; shared
  normalized rows, if any, remain with their other workspace. No external
  deletion calls. The response is a short-lived logical deletion receipt,
  not a stored tombstone. Repeated requests after success return 404.

## API

All operations follow the existing local/protected authentication rules.
Responses have `Cache-Control: no-store`. Use the following under
`/api/v1/demo/workspaces/{workspace_id}`:

| Method and path | Request / outcome |
|---|---|
| GET /privacy | Policy, report count, workspace revision, latest 50 audit actions |
| POST /privacy/withdraw | expected_privacy_revision, confirm_withdraw: true |
| POST /privacy/retention | expected_privacy_revision, days_from_now: 1 or 7, confirm_shorten: true |
| POST /privacy/delete | confirm_workspace_id, expected_workspace_revision, expected_privacy_revision, confirm_delete: true |

Audit captures only action category and server UTC timestamp in the public
view (internal rows also have owner/workspace and audit IDs). Successful
mutations only: create/migrate, accepted report, changed incident, recorded
assistance/recovery update, alert acknowledgement, consent withdrawal,
retention shortening. Exact idempotent retries do not generate extra entries;
previews/read requests do not log payloads. The audit is append-only to the
runtime role until whole-workspace purge, not tamper-evident compliance or
authentication auditing. Deletion itself returns a receipt without retaining
a linkable server tombstone. No raw evidence, indicator values, tokens, or
answer choices are recorded in the audit.

## Data and access

SQLite uses the existing transaction and enables SQLite secure_delete for its
connected repository connections. That does not prove physical erasure of
journals, backups or disks. PostgreSQL migration 004 adds policy and audit
tables with forced owner RLS. The narrow `fraud.purge_demo_workspace(uuid)`
security-definer function uses an explicit trusted owner scope and fixed
qualified SQL; it is not executable by PUBLIC. The runtime role has no table
DELETE/TRUNCATE or audit rewrite permissions. Only this function removes scoped
workspace rows; the trusted server checks confirmation and revisions before
calling it. Never grant database access to clients; the owner session setting
is trusted server state, not independently verified database identity.

Apply 004 and the new grants from [protected setup](protected-integration.md)
before starting protected mode. A missing migration or unsafe/grantless purge
capability causes startup failure, not local-mode fallback.

## Encrypted local recovery export

In RecoveryBridge choose **Encrypted recovery export / local decrypt**. Enter
a unique, strong passphrase (at least 16 characters, repeat for encryption).
The browser uses Web Crypto PBKDF2-SHA256 (600,000 iterations, random 16-byte
salt) to derive a 256-bit AES-GCM key; it uses a fresh random 12-byte nonce,
128-bit authentication tag and format binding. The JSON envelope stores only
format/algorithm parameters, salt, nonce and authenticated ciphertext. Its
filename contains no workspace/event ID. The passphrase is not sent or saved.
Use the local decrypt option on an encrypted packet with the same passphrase
to download a plaintext JSON file; file and passphrase are never uploaded.
A strong passphrase is necessary; losing it means losing access. The original
plain synthetic JSON export remains available and explicitly marked unencrypted.

## Scope and remaining gates

Logical deletion does not erase already downloaded files, Android
notifications, browser copies, transaction logs, database backups or storage
media. The dashboard clears its connected view on deletion, expiry or loss
of authorization. Existing standalone Day 1 SQLite event records are separate
from connected workspaces and are not covered by this lifecycle. They are not
available in protected mode.

Database rows/snapshots remain plaintext at rest. Before actual intake deploy
encrypted databases/volumes and backups, managed key generation/rotation and
recovery, TLS, real-user identity, short-lived credentials and revocation,
source-specific enforceable consent, secure evidence storage, backup expiry,
rate limiting, operational audit and incident response. This feature does not
turn demo token auth or synthetic attestation into production authorization.
