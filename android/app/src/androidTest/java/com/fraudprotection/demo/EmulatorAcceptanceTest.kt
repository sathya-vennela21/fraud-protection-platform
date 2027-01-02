package com.fraudprotection.demo

import android.Manifest
import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.view.inputmethod.InputMethodManager
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.core.content.ContextCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.regex.Pattern

/** Requires a disposable API 35 emulator and real loopback protected backend. */
@RunWith(AndroidJUnit4::class)
class EmulatorAcceptanceTest {
    @get:Rule val compose = createAndroidComposeRule<MainActivity>()
    private val args get() = InstrumentationRegistry.getArguments()
    private val workspace get() = requireNotNull(args.getString("workspace_id"))
    private val token get() = requireNotNull(args.getString("access_token"))
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val device get() = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
    private val manager get() = requireNotNull(context.getSystemService(NotificationManager::class.java))
    private fun permissionGranted() = ContextCompat.checkSelfPermission(
        context, Manifest.permission.POST_NOTIFICATIONS
    ) == PackageManager.PERMISSION_GRANTED

    private fun click(tag: String) = compose.onNodeWithTag(tag).performScrollTo().performClick()
    private fun fill(tag: String, value: String) {
        compose.onNodeWithTag(tag).performScrollTo().performClick().performTextInput(value)
        compose.runOnIdle {
            val activity = compose.activity
            val keyboard = activity.getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
            keyboard.hideSoftInputFromWindow(activity.window.decorView.windowToken, 0)
        }
    }
    private fun connect() {
        fill("workspace-id", workspace)
        fill("access-token", token)
    }
    private fun waitText(tag: String, value: String) {
        val match = hasTestTag(tag) and hasText(value, substring = true)
        compose.waitUntil(30_000) { compose.onAllNodes(match).fetchSemanticsNodes().isNotEmpty() }
        compose.onNode(match).performScrollTo().assertIsDisplayed()
    }
    private fun submit(channel: String, count: Int) {
        click("channel-"+channel)
        click("consent")
        click("preview-source-report")
        waitText("send-result", "Preview ready")
        click("send-report")
        waitText("send-result", "Accepted · $count reports")
    }
    private fun selectPermission(resource: String) {
        val dialog = device.wait(Until.findObject(By.res(Pattern.compile(".*:id/"+resource))), 20_000)
        assertNotNull("Android notification permission dialog missing", dialog)
        dialog!!.click()
        device.waitForIdle()
    }
    private fun feed() = ThreatGuardApi.fetch(workspace, token)
    private fun alert(title: String): DemoAlert = feed().alerts.single { it.title == title }
    private fun assertNotice(id: Int, title: String, channel: String) {
        compose.waitUntil(30_000) {
            manager.activeNotifications.any { it.tag == "threatguard-$workspace" && it.id == id }
        }
        val n = manager.activeNotifications.single { it.tag == "threatguard-$workspace" && it.id == id }.notification
        assertEquals(title, n.extras.getCharSequence(Notification.EXTRA_TITLE).toString())
        assertEquals("New fictional alerts. Open the demo to review.", n.extras.getCharSequence(Notification.EXTRA_TEXT).toString())
        assertEquals(channel, n.channelId)
        assertEquals(Notification.VISIBILITY_PRIVATE, n.visibility)
        val publicNotice = requireNotNull(n.publicVersion)
        assertEquals("ThreatGuard demo", publicNotice.extras.getCharSequence(Notification.EXTRA_TITLE).toString())
        assertEquals("Open the demo to review.", publicNotice.extras.getCharSequence(Notification.EXTRA_TEXT).toString())
    }
    private fun ack(a: DemoAlert) {
        click("alert-ack-"+a.id)
        compose.waitUntil(30_000) { feed().alerts.any { it.id == a.id && it.acknowledged } }
    }
    private fun stop() {
        click("stop-alerts")
        compose.waitUntil(10_000) { manager.activeNotifications.none { it.tag == "threatguard-$workspace" } }
    }

    @Test fun deviceReportsAndNotificationPermission() {
        assertFalse("First run requires an ungranted notification permission", permissionGranted())
        connect()
        submit("call", 1)
        click("start-alerts")
        selectPermission("permission_deny_button")
        waitText("alert-status", "OS notifications disabled")
        val first = alert("Pause and verify a sensitive request")
        waitText("alert-title-"+first.id, first.title)
        assertFalse(permissionGranted())
        assertTrue(manager.activeNotifications.isEmpty())

        click("enable-notifications")
        selectPermission("permission_allow_button")
        compose.waitUntil(10_000) { permissionGranted() }
        assertNotice(2, "ThreatGuard demo · Review", "threatguard_demo_review")
        device.openNotification()
        assertTrue("Review notification not shown in Android shade",
            device.wait(Until.hasObject(By.textContains("ThreatGuard demo")), 10_000))
        device.pressBack()
        device.waitForIdle()

        listOf("web", "email", "sms", "notification", "transaction").forEachIndexed { i, channel ->
            submit(channel, i+2)
        }
        submit("call", 6) // Stable submission ID: same built-in report must not duplicate.
        val urgent = alert("Protect the affected account now")
        waitText("alert-title-"+urgent.id, urgent.title)
        assertNotice(1, "ThreatGuard demo · Protect now", "threatguard_demo_urgent")
        ack(urgent)
        stop()
    }

    @Test fun dashboardEscalationReceived() {
        assertTrue("First device test must grant notification permission", permissionGranted())
        connect()
        click("start-alerts")
        val payment = alert("You reported an unfamiliar payment")
        assertTrue(payment.pending)
        waitText("alert-title-"+payment.id, payment.title)
        assertNotice(1, "ThreatGuard demo · Protect now", "threatguard_demo_urgent")
        ack(payment)
        stop()
    }
}
