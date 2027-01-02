package com.fraudprotection.demo

import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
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

    fun intakeDraft(channel: Channel): JsonObject = buildJsonObject {
        val sample = ReportDraft(channel=channel).sample().copy(consent=true).toSubmission()
        put("submission_id", UUID.nameUUIDFromBytes("android-reviewed-v1/${channel.wireName}".toByteArray(Charsets.UTF_8)).toString())
        put("fictional_only", true)
        put("client", "android_debug")
        put("source_method", "built_in_fixture")
        for (key in listOf("source", "occurred_at", "network", "context")) put(key, sample.getValue(key))
    }

    fun preview(workspace: String, channel: Channel, token: String = ""): JsonObject {
        val draft = intakeDraft(channel)
        val result = post(workspace, "preview", draft, token)
        require(result.getValue("verification_status").jsonPrimitive.content == "unverified")
        require(result.getValue("draft").jsonObject.getValue("submission_id") == draft.getValue("submission_id"))
        require(result.getValue("draft").jsonObject.getValue("source").jsonObject.getValue("channel").jsonPrimitive.content == channel.wireName)
        return result
    }

    fun confirm(workspace: String, review: JsonObject, token: String = ""): String {
        val id = workspaceId(workspace)
        val payload = buildJsonObject {
            put("draft", review.getValue("draft"))
            put("preview_token", review.getValue("preview_token"))
            put("consent_to_store_and_assess", true)
        }
        val result = post(id, "confirm", payload, token)
        require(result.getValue("mode").jsonPrimitive.content == "synthetic_demo")
        require(result.getValue("workspace_id").jsonPrimitive.content == id)
        val events = result.getValue("events").jsonArray.size
        val cases = result.getValue("incidents").jsonArray.size
        val priority = result.getValue("assessment").jsonObject.getValue("priority").jsonPrimitive.content.replace('_',' ')
        return "Accepted · $events reports · $cases candidate incidents · $priority"
    }

    private fun post(workspace: String, action: String, payload: JsonObject, token: String): JsonObject {
        check(BuildConfig.DEBUG) { "Demo submission is debug-only" }
        require(action in listOf("preview", "confirm"))
        val id = workspaceId(workspace)
        val connection = URL("http://127.0.0.1:8000/api/v1/demo/workspaces/$id/intake/$action").openConnection() as HttpURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 5000
            connection.readTimeout = 10000
            connection.requestMethod = "POST"
            connection.setRequestProperty("Content-Type", "application/json")
            accessHeader(token)?.let { connection.setRequestProperty("Authorization", it) }
            connection.doOutput = true
            connection.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
            require(connection.responseCode == 200) { "Local backend rejected the demo intake" }
            return Json.parseToJsonElement(connection.inputStream.bufferedReader().use { it.readText() }).jsonObject
        } finally {
            connection.disconnect()
        }
    }
}
