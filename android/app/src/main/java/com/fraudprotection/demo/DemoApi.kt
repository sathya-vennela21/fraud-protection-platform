package com.fraudprotection.demo

import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.put

/** Fixed loopback-only debug transport; never sends edited report drafts. */
internal object DemoApi {
    fun workspaceId(value: String): String {
        val clean = value.trim().lowercase()
        require(Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").matches(clean))
        return UUID.fromString(clean).toString()
    }

    fun body(channel: Channel) = buildJsonObject {
        put("submission_id", UUID.nameUUIDFromBytes("android-fictional-v1/${channel.wireName}".toByteArray(Charsets.UTF_8)).toString())
        put("event", ReportDraft(channel=channel).sample().copy(consent=true).toSubmission())
    }

    fun accessHeader(token: String): String? {
        if (token.isEmpty()) return null
        require(Regex("^[A-Za-z0-9_-]{43,128}$").matches(token)) { "Invalid demo access token" }
        return "Bearer $token"
    }

    fun send(workspace: String, channel: Channel, token: String = ""): String {
        check(BuildConfig.DEBUG) { "Demo submission is debug-only" }
        val id = workspaceId(workspace)
        val connection = URL("http://127.0.0.1:8000/api/v1/demo/workspaces/$id/events").openConnection() as HttpURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 5000
            connection.readTimeout = 10000
            connection.requestMethod = "POST"
            connection.setRequestProperty("Content-Type", "application/json")
            accessHeader(token)?.let { connection.setRequestProperty("Authorization", it) }
            connection.doOutput = true
            connection.outputStream.use { it.write(body(channel).toString().toByteArray(Charsets.UTF_8)) }
            require(connection.responseCode == 200) { "Local backend rejected the demo submission" }
            val result = Json.parseToJsonElement(connection.inputStream.bufferedReader().use { it.readText() }).jsonObject
            require(result.getValue("mode").jsonPrimitive.content == "synthetic_demo")
            require(result.getValue("workspace_id").jsonPrimitive.content == id)
            val events = result.getValue("events").jsonArray.size
            val cases = result.getValue("incidents").jsonArray.size
            val priority = result.getValue("assessment").jsonObject.getValue("priority").jsonPrimitive.content.replace('_',' ')
            return "Accepted · $events reports · $cases candidate incidents · $priority"
        } finally {
            connection.disconnect()
        }
    }
}
