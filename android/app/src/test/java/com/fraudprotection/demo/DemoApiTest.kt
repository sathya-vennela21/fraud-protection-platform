package com.fraudprotection.demo

import org.junit.Assert.*
import org.junit.Test
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class DemoApiTest {
    @Test fun stableIdsAndFictionalPayloads() {
        val ids = Channel.entries.map { ch ->
            val body = DemoApi.body(ch)
            assertEquals(body, DemoApi.body(ch))
            val event = body.getValue("event").jsonObject
            assertEquals("synthetic_fixture",event.getValue("collection_method").jsonPrimitive.content)
            assertEquals(ch.wireName,event.getValue("source").jsonObject.getValue("channel").jsonPrimitive.content)
            body.getValue("submission_id").jsonPrimitive.content
        }
        assertEquals(6,ids.toSet().size)
    }
    @Test fun reviewedDraftIsStableAndContainsNoStorageConsent() {
        val ids = Channel.entries.map { channel ->
            val draft = DemoApi.intakeDraft(channel)
            assertEquals(draft, DemoApi.intakeDraft(channel))
            assertEquals("android_debug", draft.getValue("client").jsonPrimitive.content)
            assertEquals("built_in_fixture", draft.getValue("source_method").jsonPrimitive.content)
            assertEquals(channel.wireName, draft.getValue("source").jsonObject.getValue("channel").jsonPrimitive.content)
            assertFalse(draft.containsKey("consent_to_store"))
            assertFalse(draft.containsKey("collection_method"))
            draft.getValue("submission_id").jsonPrimitive.content
        }
        assertEquals(6, ids.toSet().size)
    }
    @Test fun accessTokenHeaderIsOptionalAndStrict() {
        assertNull(DemoApi.accessHeader(""))
        val token = "a".repeat(43)
        assertEquals("Bearer $token", DemoApi.accessHeader(token))
        assertTrue(runCatching { DemoApi.accessHeader("token") }.isFailure)
        assertTrue(runCatching { DemoApi.accessHeader(token+"\r\n") }.isFailure)
    }
    @Test fun workspaceOnlyAcceptsUuid() {
        assertEquals("00000000-0000-4000-8000-000000000001",DemoApi.workspaceId("00000000-0000-4000-8000-000000000001"))
        assertTrue(runCatching { DemoApi.workspaceId("https://example.com") }.isFailure)
        assertTrue(runCatching { DemoApi.workspaceId("../events") }.isFailure)
    }
}
