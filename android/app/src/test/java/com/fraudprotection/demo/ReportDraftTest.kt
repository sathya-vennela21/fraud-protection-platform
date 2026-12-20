package com.fraudprotection.demo

import java.io.File
import kotlinx.serialization.json.JsonArray
import org.junit.Assert.*
import org.junit.Test
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive

class ReportDraftTest {
    @Test fun sixChannelsUseUemSubmissionContract() {
        val samples = Channel.entries.map { channel ->
            val draft = ReportDraft(channel=channel).sample().copy(consent=true)
            assertTrue(draft.validationErrors().toString(), draft.validationErrors().isEmpty())
            val event = draft.toSubmission()
            assertEquals(channel.wireName, event.getValue("source").jsonObject.getValue("channel").jsonPrimitive.content)
            assertEquals("synthetic_fixture",event.getValue("collection_method").jsonPrimitive.content)
            assertFalse(event.containsKey("risk_score"))
            assertFalse(event.containsKey("event_id"))
            assertFalse(event.containsKey("incident_id"))
            event
        }
        // Optional CI handoff: only export the validated fictional example submissions.
        System.getenv("UEM_CONTRACT_OUT")?.takeIf { it.isNotBlank() }?.let { output ->
            File(output).writeText(JsonArray(samples).toString(), Charsets.UTF_8)
        }
    }
    @Test fun consentRequiredAndNoActualSecrets() {
        val noConsent=ReportDraft().sample()
        assertTrue(noConsent.validationErrors().isNotEmpty())
        val json = ReportDraft(channel=Channel.SMS).sample().copy(consent=true,sensitiveInfoType="otp").toSubmission()
        assertEquals("otp",json.getValue("context").jsonObject.getValue("sensitive_info_shared").jsonPrimitive.content)
        assertFalse(json.containsKey("otp"))
    }
    @Test fun originsDropPathsAndRejectCredentials() {
        assertEquals("https://rental.example:8443",safeOrigin("https://Rental.Example:8443/path?token=DEMO#fragment"))
        assertNull(safeOrigin("https://user:password@rental.example"))
        assertNull(safeOrigin("file:///a"))
        assertNull(safeOrigin("https://rental.example:70000"))
    }
    @Test fun networkRoleAndPortValidated() {
        assertTrue(ReportDraft().sample().copy(consent=true, networkPort="70000").validationErrors().isNotEmpty())
        assertTrue(ReportDraft().sample().copy(consent=true, networkRole="").validationErrors().isNotEmpty())
        assertTrue(ReportDraft().sample().copy(consent=true, networkIp="").validationErrors().isNotEmpty())
        assertTrue(isIpLiteral("192.0.2.12"))
        assertTrue(isIpLiteral("2001:db8::5"))
        assertFalse(isIpLiteral("rental.example"))
        assertFalse(isIpLiteral("192.0.2.999"))
        assertFalse(isIpLiteral("2001:::5"))
        assertFalse(isIpLiteral("::1:"))
        assertFalse(isIpLiteral(":1::"))
        val call=ReportDraft(channel=Channel.CALL).sample().copy(consent=true).toSubmission()
        assertTrue(call.getValue("network").jsonArray.isEmpty())
    }
    @Test fun timezoneRequiredAndPaymentMasked() {
        assertTrue(ReportDraft().sample().copy(consent=true, occurredAt="2026-12-20T10:00:00").validationErrors().isNotEmpty())
        assertEquals(150000L,amountMinor("1500.00"))
        val tx=ReportDraft(channel=Channel.TRANSACTION).sample().copy(consent=true)
        assertTrue(tx.copy(maskedReference="1234567890123456").validationErrors().isNotEmpty())
        assertEquals("150000",tx.toSubmission().getValue("source").jsonObject.getValue("amount_minor").jsonPrimitive.content)
    }
}
