package com.fraudprotection.demo

import org.junit.Assert.*
import org.junit.Test

class ThreatGuardApiTest {
    private val wid="00000000-0000-4000-8000-000000000001"
    private val eid="00000000-0000-4000-8000-000000000002"
    private val first="00000000-0000-4000-8000-000000000003"
    private val second="00000000-0000-4000-8000-000000000004"
    private val third="00000000-0000-4000-8000-000000000005"
    private fun item(id:String,priority:String,ack:String="null",withdrawn:String="null") =
        """{"alert_id":"$id","anchor_event_id":"$eid","priority":"$priority","title":"Demo alert","instruction":"Review privately","acknowledged_at":$ack,"withdrawn_at":$withdrawn,"verdict":"unverified"}"""
    private fun feed(vararg items:String) =
        """{"workspace_id":"$wid","mode":"synthetic_demo","revision":3,"alerts":[${items.joinToString(",")}]}"""
    @Test fun pendingAndSeenFilter() {
        val data=ThreatGuardApi.decode(feed(item(first,"protect_now"),item(second,"review","\"2026-12-20T04:30:00Z\""),item(third,"verify_first",withdrawn="\"2026-12-20T04:30:00Z\"")),wid)
        assertEquals(3,data.revision)
        assertEquals(listOf(first),data.pending().map{it.id})
        assertEquals(listOf(first),data.newPending(emptySet()).map{it.id})
        assertTrue(data.newPending(setOf(first)).isEmpty())
    }
    @Test fun rejectsWrongWorkspaceDuplicateOrUnknownPriority() {
        assertTrue(runCatching { ThreatGuardApi.decode(feed(item(first,"review")),eid) }.isFailure)
        assertTrue(runCatching { ThreatGuardApi.decode(feed(item(first,"review"),item(first,"review")),wid) }.isFailure)
        assertTrue(runCatching { ThreatGuardApi.decode(feed(item(first,"confirmed_fraud")),wid) }.isFailure)
    }
}
