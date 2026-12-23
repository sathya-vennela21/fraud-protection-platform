package com.fraudprotection.demo

import java.net.HttpURLConnection
import java.net.URL
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.int
import kotlinx.serialization.json.put

internal data class DemoAlert(
    val id: String,
    val anchorEventId: String,
    val priority: String,
    val title: String,
    val instruction: String,
    val acknowledged: Boolean,
    val withdrawn: Boolean,
) {
    val pending: Boolean get() = !acknowledged && !withdrawn
}
internal data class DemoAlertFeed(val revision: Int, val alerts: List<DemoAlert>) {
    fun newPending(seen: Set<String>): List<DemoAlert> =
        alerts.filter { it.pending && it.id !in seen }
    fun pending(): List<DemoAlert> =
        alerts.filter { it.pending }.sortedBy {
            when (it.priority) { "protect_now" -> 0; "verify_first" -> 1; else -> 2 }
        }
}

internal object ThreatGuardApi {
    fun decode(payload: String, workspace: String): DemoAlertFeed {
        val data = Json.parseToJsonElement(payload).jsonObject
        require(data.getValue("mode").jsonPrimitive.content == "synthetic_demo")
        require(data.getValue("workspace_id").jsonPrimitive.content == DemoApi.workspaceId(workspace))
        val revision = data.getValue("revision").jsonPrimitive.int
        require(revision >= 0)
        val alerts = data.getValue("alerts").jsonArray.map { item ->
            val a = item.jsonObject
            require(a.getValue("verdict").jsonPrimitive.content == "unverified")
            val priority = a.getValue("priority").jsonPrimitive.content
            require(priority in setOf("review", "verify_first", "protect_now"))
            DemoAlert(
                id = DemoApi.workspaceId(a.getValue("alert_id").jsonPrimitive.content),
                anchorEventId = DemoApi.workspaceId(a.getValue("anchor_event_id").jsonPrimitive.content),
                priority = priority,
                title = a.getValue("title").jsonPrimitive.content,
                instruction = a.getValue("instruction").jsonPrimitive.content,
                acknowledged = a.getValue("acknowledged_at") != JsonNull,
                withdrawn = a.getValue("withdrawn_at") != JsonNull,
            )
        }
        require(alerts.map { it.id }.distinct().size == alerts.size)
        return DemoAlertFeed(revision,alerts)
    }

    fun fetch(workspace: String, token: String): DemoAlertFeed = request(workspace,token)
    fun acknowledge(workspace: String, token: String, alertId: String, revision: Int): DemoAlertFeed {
        require(revision>=0)
        return request(workspace,token,DemoApi.workspaceId(alertId),revision)
    }

    private fun request(workspace: String, token: String, alertId: String? = null, revision: Int = 0): DemoAlertFeed {
        check(BuildConfig.DEBUG) { "ThreatGuard alert feed is debug-only" }
        val id = DemoApi.workspaceId(workspace)
        val suffix = if(alertId==null) "" else "/$alertId/acknowledge"
        val conn = URL("http://127.0.0.1:8000/api/v1/demo/workspaces/$id/alerts$suffix").openConnection() as HttpURLConnection
        try {
            conn.instanceFollowRedirects=false
            conn.connectTimeout=5000
            conn.readTimeout=10000
            conn.requestMethod=if(alertId==null) "GET" else "POST"
            conn.useCaches=false
            DemoApi.accessHeader(token)?.let { conn.setRequestProperty("Authorization",it) }
            if(alertId!=null) {
                conn.setRequestProperty("Content-Type","application/json")
                conn.doOutput=true
                conn.outputStream.use { it.write(buildJsonObject { put("expected_revision",revision) }.toString().toByteArray(Charsets.UTF_8)) }
            }
            require(conn.responseCode==200) { "Local alert feed unavailable or changed" }
            return decode(conn.inputStream.bufferedReader().use { it.readText() },id)
        } finally {
            conn.disconnect()
        }
    }
}
