# CE-05, CE-07 and CE-08 runtime acceptance

The `android-emulator` job in Day 1 engineering checks provisions a disposable
API 35 emulator, a fresh PostgreSQL 16 database and loopback API/browser servers.
It assembles and installs the actual debug APK and a separate instrumentation
APK. A new synthetic workspace and ephemeral owner token are used only by
this test; no real data or external mitigation is involved.

Acceptance assertions:

1. Use the installed app's controls to send the built-in Call report. Deny the
   OS notification permission and verify the in-app alert still appears, with
   no active OS notification. Grant permission through the OS dialog, check
   the notification shade and generic public/private notification content.
2. Use the app controls to send the five remaining report channels, then retry
   the Call report. Check the protected backend persists six reports, seven
   direct graph edges, one candidate incident and an unlinked transaction.
   Check the redacted urgent OS notification, acknowledge it in Android and
   stop monitoring (posted notifications must be cleared).
3. Connect the browser to **that same workspace** (no browser fixture replay).
   Verify acknowledgement history, graph, CyberCopilot answers, payment
   escalation, RecoveryBridge register/packet, checklist progress, incident
   closure, and reconnect persistence. Original unrelated transaction evidence
   must not enter the Call recovery packet.
4. Reopen the installed Android app, view the dashboard-created payment
   alert, verify the urgent notification and acknowledge it. Query the actual
   API to confirm that acknowledgement, the closed candidate, and exactly six
   reports remain persisted.

The job fails if the emulator cannot boot, the APK cannot be installed, the
instrumentation result is not successful, or an acceptance assertion fails.
Check its GitHub Actions result before marking device verification complete.
The existing Android unit/build/contract and dashboard standalone smoke jobs
remain independent. The optional `ANDROID_WORKSPACE_ID` browser smoke mode
expects a populated six-report workspace with the original urgent alert already
acknowledged; by itself it does not prove Android execution.

A passing test covers this synthetic Android 15 emulator only, not all
handsets, background monitoring, genuine fraud detection, real-time
interception, confirmed user receipt, or automatic bank/provider action.
