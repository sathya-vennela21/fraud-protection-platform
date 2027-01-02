# CE-05 — ThreatGuard protective alert delivery

ThreatGuard extends the existing contextual guidance into a durable, owner-scoped
alert feed shared by the connected dashboard and Android debug application. This
is a synthetic prototype; alerts are precautionary, not confirmed fraud verdicts.

## What generates an alert?

| Trigger | Priority | Evidence |
| --- | --- | --- |
| Reported sensitive request | Verify first | Selected report ID |
| Reported sensitive disclosure | Protect now | Selected report ID |
| Reported mail authentication anomaly | Review | Selected report ID |
| Direct cross-channel correlation | Review | New report and direct matching report IDs |
| User affirmatively reports sensitive disclosure | Protect now | Selected report and answer ID |
| User affirmatively reports an unfamiliar payment | Protect now | Selected report and answer ID |

The correlation rule emits one alert for a newly accepted report with direct
matching edges, not one for every pair. Mere proximity, IP addresses, domain-only
matches, and a transaction observation alone do not establish fraud or shared
attribution. A weak isolated report produces no alert, which is not a safety
verdict. Answer-based alerts do not inherit another report's evidence. A repeated
affirmative answer or duplicate submission does not create another alert.
Correcting an answer withdraws its active alert while preserving its historical
record; a later affirmative answer can create a fresh alert. Original disclosure
evidence remains independent and is not withdrawn by an answer.

Each alert includes a stable UUID, rule code, priority, evidence event IDs,
optional direct candidate matches and answer ID, timestamp, and optional source
reference. Candidate incident ID is the candidate association at creation,
not confirmed attribution. Acknowledgement records review only; it never proves
mitigation, financial recovery, or actual delivery. Acknowledgement does not change
original reports, assistance answers, incident statuses or recovery progress.
Withdrawn historical alerts are not actionable notifications.

## API and persistence

- `GET /api/v1/demo/workspaces/{workspace_id}/alerts` returns the feed and revision.
- `POST /api/v1/demo/workspaces/{workspace_id}/alerts/{alert_id}/acknowledge` takes
  `{"expected_revision": 1}` (use the current feed revision).
  Stale updates return 409, unknown/foreign objects return 404. A previously
  acknowledged alert is an idempotent success. Withdrawn alerts cannot be newly
  acknowledged.
- The feed is persisted separately from original workspace and answer snapshots.
  SQLite creates its table automatically. PostgreSQL migration 003 adds a
  forced-RLS feed table under the same owner scope and workspace foreign key.
  Report/answer and alert updates share the same transaction and workspace lock.
  No external notice is sent within that DB transaction.
- In protected mode the same verified access token is required. Previous
  workspace and evidence records are unchanged. This milestone does not
  retroactively generate alerts for events or answers accepted before upgrade.
  Use a fresh synthetic replay to see the complete lifecycle.

## PostgreSQL upgrade

For an existing protected demo, apply
`database/migrations/003_threatguard_alerts.sql` as the migration owner after
001 and 002. Grant the restricted runtime role only the additional privileges:

```sql
GRANT SELECT, INSERT ON fraud.demo_alert_feeds TO fraud_runtime;
GRANT UPDATE (feed) ON fraud.demo_alert_feeds TO fraud_runtime;
```

Restart the backend. Protected startup fails closed unless the migration,
forced RLS and role configuration are present. For a fresh database follow
[protected integration](protected-integration.md). CI provisions all three
migrations and uses a disposable restricted role.

## Dashboard demonstration

Create a connected local or protected workspace and replay the six synthetic
reports. ThreatGuard's alert panel refreshes on event/answer changes and polls
every 2.5 seconds. Inspect evidence references, select **Review report** to
focus the linked event, or acknowledge an alert. History persists on reconnect.
Select Call and answer Yes to unrecognized payment in CyberCopilot; the new
urgent alert appears. The unrelated transaction report remains separate.

## Android notification demonstration

1. Install the debug APK and use `adb reverse tcp:8000 tcp:8000`. Open the same
   workspace and enter the matching protected-mode token if applicable.
2. Choose **Start alert monitoring**. On Android 13+ the app requests
   `POST_NOTIFICATIONS` only after this user action. Earlier supported Android
   versions use notification channels and the system notification setting.
   Denying permission leaves the in-app alert feed available.
3. Keep the app in the foreground. Send a built-in fictional report or submit
   new reports/answers from the connected dashboard. The app polls every
   four seconds (plus network duration) and displays pending alerts.
4. New pending alerts are grouped into a redacted OS notification summary
   for each polling batch, with a high-priority channel for protect-now
   alerts and a normal review channel. The notification opens the app.
   No sender, URL, payment amount, evidence or access token appears in the
   notification. When notifications are disabled, the in-app list still works.
5. Acknowledge in Android or dashboard. Acknowledged/withdrawn alerts are not
   new notifications. Deduplication is kept in memory for the selected
   workspace/token during the screen session; unacknowledged alerts may appear
   again after restart. Stop monitoring or change workspace to cancel its
   posted notifications and stop polling. Leaving the foreground suspends polling.

No notification permission in the release manifest. No push service, Android
background worker, automatic call/SMS/payment interception, external bank
communication or real user monitoring. Android CI compiles and runs the feed
parser/filter tests. The separate Android emulator acceptance job exercises
actual API 35 permission denial/grant, notification shade display, redacted
notification content, UI report submission and acknowledgement. Its outcome
must be checked in GitHub Actions; a passing emulator run is not a physical
handset test.
The device can suppress alerts, and posting is not proof of delivery/read.

Official references: [Android notification runtime permission](https://developer.android.com/develop/ui/compose/notifications/notification-permission),
[RBI financial awareness guidance](https://rbi.org.in/commonperson/images/FAME202426022024.pdf)
and [National Cyber Crime Reporting Portal](https://cybercrime.gov.in/).
