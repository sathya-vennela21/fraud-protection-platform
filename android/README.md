# Android foundation — Day 1

Kotlin + Jetpack Compose local prototype. The preview remains offline; the debug-only integration can transmit built-in synthetic examples to a fixed loopback backend. No sensitive device permissions or real monitoring.

## Open and run

- Android Studio with Android SDK Platform 35 and JDK 17 (or compatible newer JDK).
- Gradle 8.9; project uses Android Gradle Plugin 8.7.3, Kotlin 2.0.21 and Compose BOM 2024.12.01.
- Open the android/ directory in Android Studio, sync and run the app on an API 26+ emulator or device.
- Use the included Gradle 8.9 wrapper (distribution checksum pinned), from android/:

    ./gradlew :app:testDebugUnitTest :app:assembleDebug

On Windows PowerShell use .\gradlew.bat with the same task names. The first run downloads dependencies and requires network access.

APK output: app/build/outputs/apk/debug/app-debug.apk. The debug APK is for local testing only. No signing keys, SDK paths or APK are committed.

## Test the flow

Select one of six channels → fill the fictional example → review or edit known source fields → optionally add a reported IP, role, protocol and port → choose requested action / type of information shared → confirm fictional-data consent → preview UEM submission. Switching channel clears incompatible data. Clear report removes the in-memory draft. No raw message, full financial reference, OTP value or evidence upload field exists; do not enter actual personal data in allowed text fields.

The mock repository builds the client submission JSON only. URL paths, fragments and queries are dropped and credential-bearing URLs rejected. The app uses the same field names/discriminators as backend UEM v1.0; the server will ultimately perform authoritative validation, assign event ID and ingestion time, and normalise indicators. No source IP is inferred from call/SMS events.

## Scope and tests

- Kotlin JVM unit tests cover all six channels, consent, URL minimisation, timezone, network roles/ports and masked payment context.
- The release manifest contains no network or sensitive device permissions; debug adds only Internet permission. Drafts and previews stay in Compose memory, not persistence. A process restart clears them.
- Real event submission, authenticated API integration, secure evidence collection and production notifications remain later milestones. No actual security monitoring or protection is claimed.
- Merge after backend Day 1 PR #1. No paid services, API keys or cloud resources are needed.

## Connected debug demo

Follow [the conventional integration setup](../docs/conventional-integration.md). Use adb reverse tcp:8000 tcp:8000, paste the dashboard workspace ID, affirm fictional-data consent and send the selected built-in sample. Edited report text is never transmitted.

## ThreatGuard device alerts (debug only)

Enter the connected workspace and optional protected-mode token, then opt in to
foreground alert monitoring. The app requests notification permission when
needed and polls the synthetic feed while resumed. The in-app alert feed works
even if notifications are denied. See [CE-05 alert delivery](../docs/threatguard-alerts.md)
for manual device acceptance and scope.

### CE-15 reviewed intake

After connecting a new synthetic workspace, choose a channel, attest fictional
data and select **Preview built-in fictional example**. Review the normalized
server preview, then **Confirm storage and assessment**. Discarding the preview
does not create an event. The preview expires after 10 minutes or backend
restart. Retry a fixed sample safely with its stable submission ID. Edited
reports remain local. See [CE-15](../docs/authorized-intake.md).
