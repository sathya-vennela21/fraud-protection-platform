package com.fraudprotection.demo

import java.math.BigDecimal
import java.net.URI
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.put

enum class Channel(val wireName: String, val label: String, val entryPoint: String, val identifierLabel: String) {
    WEB("web", "Website", "browser", "Website URL"),
    SMS("sms", "SMS", "sms_inbox", "Sender number or ID"),
    CALL("call", "Call", "call_interface", "Caller number (E.164)"),
    EMAIL("email", "Email", "email_inbox", "Sender email"),
    TRANSACTION("transaction", "Transaction", "payment_app", "Merchant"),
    NOTIFICATION("notification", "Notification", "notification", "Application package")
}

data class ReportDraft(
    val channel: Channel = Channel.WEB,
    val identifier: String = "",
    val link: String = "",
    val application: String = "",
    val occurredAt: String = OffsetDateTime.now().withNano(0).format(DateTimeFormatter.ISO_OFFSET_DATE_TIME),
    val direction: String = "unknown",
    val duration: String = "",
    val amountInr: String = "",
    val maskedReference: String = "",
    val claimedOrganisation: String = "",
    val requestedAction: String = "unknown",
    val sensitiveInfoType: String = "unknown",
    val networkIp: String = "",
    val networkPort: String = "",
    val networkRole: String = "",
    val networkProtocol: String = "unknown",
    val consent: Boolean = false,
) {
    fun validationErrors(): List<String> = buildList {
        if (!consent) add("Confirm this report contains only fictional information.")
        if (identifier.isBlank()) add("Enter the source identifier.")
        else when (channel) {
            Channel.WEB -> if (safeOrigin(identifier) == null) add("Enter a valid HTTP(S) URL without credentials.")
            Channel.CALL -> if (!PHONE.matches(identifier.trim())) add("Enter a fictional E.164 phone number (including + country code).")
            Channel.EMAIL -> if (!EMAIL.matches(identifier.trim()) || identifier.length > 200) add("Enter a valid fictional email address.")
            else -> if (identifier.trim().length > 200) add("Keep the source identifier under 200 characters.")
        }
        if (link.isNotBlank() && channel in listOf(Channel.SMS, Channel.EMAIL, Channel.NOTIFICATION) && safeOrigin(link) == null)
            add("Enter a valid optional HTTP(S) URL without credentials.")
        if (runCatching { OffsetDateTime.parse(occurredAt.trim()) }.isFailure)
            add("Use an ISO-8601 occurrence time including an offset (e.g. +05:30).")
        if (application.trim().length > 200 || claimedOrganisation.trim().length > 200) add("Keep application and organisation under 200 characters.")
        if (requestedAction !in ACTIONS || sensitiveInfoType !in INFO_TYPES) add("Choose valid context options.")
        if (channel == Channel.CALL) {
            if (direction !in DIRECTIONS) add("Choose a valid call direction.")
            if (duration.isNotBlank() && (duration.toIntOrNull()?.let { it in 0..86400 } != true)) add("Call duration must be 0–86400 seconds.")
        }
        if (channel == Channel.TRANSACTION) {
            if (amountInr.isNotBlank() && amountMinor(amountInr) == null) add("Enter a non-negative INR amount with at most two decimal places.")
            if (maskedReference.isNotBlank() && !MASKED.matches(maskedReference.trim())) add("Use a masked reference such as ****1234, never a full number.")
        }
        if (networkIp.isBlank()) {
            if (networkPort.isNotBlank() || networkRole.isNotBlank() || networkProtocol != "unknown")
                add("Network metadata requires an explicitly supplied IP address.")
        } else {
            if (!isIpLiteral(networkIp.trim())) add("Enter a valid literal IPv4 or IPv6 host address.")
            if (networkRole !in NETWORK_ROLES) add("Choose the observed IP role.")
            if (networkProtocol !in PROTOCOLS) add("Choose a valid protocol.")
            if (networkPort.isNotBlank() && (networkPort.toIntOrNull()?.let { it in 1..65535 } != true))
                add("Port must be between 1 and 65535.")
        }
    }

    /** Builds only the client submission schema; no risk, incident, OTP value or server ID. */
    fun toSubmission(): JsonObject {
        require(validationErrors().isEmpty()) { "Invalid synthetic report" }
        return buildJsonObject {
            put("source", buildJsonObject {
                put("channel", channel.wireName)
                put("entry_point", channel.entryPoint)
                optionalText("application", application)
                when (channel) {
                    Channel.WEB -> put("url", safeOrigin(identifier)!!)
                    Channel.SMS -> {
                        put("sender_id", identifier.trim())
                        put("links", buildJsonArray { safeOrigin(link)?.let { add(it) } })
                    }
                    Channel.CALL -> {
                        put("caller_number", identifier.trim())
                        put("direction", direction)
                        duration.toIntOrNull()?.let { put("duration_seconds", it) }
                    }
                    Channel.EMAIL -> {
                        val email = identifier.trim()
                        put("sender_email", email.substringBeforeLast("@") + "@" + email.substringAfterLast("@").lowercase())
                        put("links", buildJsonArray { safeOrigin(link)?.let { add(it) } })
                    }
                    Channel.TRANSACTION -> {
                        put("merchant", identifier.trim())
                        amountMinor(amountInr)?.let { put("amount_minor", it); put("currency", "INR") }
                        optionalText("masked_reference", maskedReference)
                        put("status", "reported")
                    }
                    Channel.NOTIFICATION -> {
                        put("package_name", identifier.trim())
                        safeOrigin(link)?.let { put("link", it) }
                    }
                }
            })
            put("occurred_at", OffsetDateTime.parse(occurredAt.trim()).format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
            put("collection_method", "synthetic_fixture")
            put("consent_to_store", true)
            put("context", buildJsonObject {
                optionalText("claimed_organisation", claimedOrganisation)
                put("requested_action", requestedAction)
                put("sensitive_info_shared", sensitiveInfoType)
            })
            put("network", buildJsonArray {
                if (networkIp.isNotBlank()) add(buildJsonObject {
                    put("ip", networkIp.trim())
                    put("role", networkRole)
                    put("protocol", networkProtocol)
                    put("origin", "synthetic_fixture")
                    networkPort.toIntOrNull()?.let { put("port", it) }
                })
            })
        }
    }

    fun sample(): ReportDraft = ReportDraft(channel = channel).copy(
        identifier = when(channel) {
            Channel.WEB -> "https://rental.example"
            Channel.SMS, Channel.CALL -> "+12025550101"
            Channel.EMAIL -> "support@rental.example"
            Channel.TRANSACTION -> "Demo Merchant"
            Channel.NOTIFICATION -> "example.demo"
        },
        link = if (channel in listOf(Channel.SMS, Channel.EMAIL, Channel.NOTIFICATION)) "https://rental.example" else "",
        occurredAt = "2026-12-20T10:" + when(channel) { Channel.WEB -> "00"; Channel.EMAIL -> "03"; Channel.CALL -> "05"; Channel.SMS -> "08"; Channel.NOTIFICATION -> "10"; Channel.TRANSACTION -> "12" } + ":00+05:30",
        claimedOrganisation = "Demo Rental",
        requestedAction = if (channel == Channel.CALL || channel == Channel.SMS) "share_otp" else "make_payment",
        sensitiveInfoType = if(channel == Channel.TRANSACTION) "otp" else "unknown",
        amountInr = if(channel == Channel.TRANSACTION) "1500.00" else "",
        maskedReference = if(channel == Channel.TRANSACTION) "****1234" else "",
        networkIp = if(channel == Channel.WEB) "192.0.2.12" else "",
        networkPort = if(channel == Channel.WEB) "443" else "",
        networkRole = if(channel == Channel.WEB) "website_host" else "",
        networkProtocol = if(channel == Channel.WEB) "https" else "unknown",
        consent = false,
    )

    companion object {
        val ACTIONS = listOf("unknown", "click_link", "share_otp", "share_credentials", "make_payment", "install_app", "none")
        val INFO_TYPES = listOf("unknown", "none", "otp", "credentials", "card_details")
        val DIRECTIONS = listOf("unknown", "incoming", "outgoing")
        val NETWORK_ROLES = listOf("website_host", "mail_relay", "reported_source", "reported_destination")
        val PROTOCOLS = listOf("unknown", "tcp", "udp", "http", "https", "smtp")
        private val PHONE = Regex("^\\+[1-9]\\d{6,14}$")
        private val EMAIL = Regex("^[^\\s@]+@[^\\s@]+$")
        private val MASKED = Regex("^\\*{2,16}[A-Z0-9]{1,4}$")
    }
}

private fun JsonObjectBuilder.optionalText(key: String, value: String) {
    if (value.isNotBlank()) put(key, value.trim())
}

/** Privacy-minimised HTTP(S) origin. No DNS/network action, no path/query/fragment. */
internal fun safeOrigin(value: String): String? = runCatching {
    val text = value.trim()
    require(text.length in 1..2048 && text.none { it.isWhitespace() })
    val uri = URI(text)
    val scheme = uri.scheme?.lowercase()
    require(scheme == "http" || scheme == "https")
    require(uri.rawUserInfo == null)
    val hostname = uri.host?.lowercase()?.trimEnd('.') ?: error("No host")
    require(hostname.isNotBlank() && hostname.length <= 253)
    val port = uri.port
    require(port == -1 || port in 1..65535)
    val host = hostname.removePrefix("[").removeSuffix("]")
    require('%' !in host)
    val displayHost = if (':' in host) "[$host]" else host
    "$scheme://$displayHost" + if (port == -1) "" else ":$port"
}.getOrNull()

internal fun amountMinor(value: String): Long? = runCatching {
    val text = value.trim()
    require(text.matches(Regex("^\\d{1,12}(\\.\\d{1,2})?$")))
    BigDecimal(text).movePointRight(2).longValueExact()
}.getOrNull()

private fun ipv4(value: String): Boolean {
    val parts = value.split('.')
    return parts.size == 4 && parts.all { it.matches(Regex("^(0|[1-9]\\d{0,2})$")) && (it.toIntOrNull()?.let { n -> n in 0..255 } == true) }
}

/** Validate a literal only; never use a hostname resolution API. */
internal fun isIpLiteral(value: String): Boolean {
    if (':' !in value) return ipv4(value)
    if (value.count { it == ':' } < 2 || !value.matches(Regex("^[0-9A-Fa-f:.]+$"))) return false
    val hasCompression = "::" in value
    if (":::" in value || value.indexOf("::") != value.lastIndexOf("::")) return false
    if ((value.startsWith(':') && !value.startsWith("::")) || (value.endsWith(':') && !value.endsWith("::"))) return false
    val pieces = value.split(':').filter { it.isNotEmpty() }
    var groups = 0
    for ((index, piece) in pieces.withIndex()) {
        if ('.' in piece) {
            if (index != pieces.lastIndex || !value.endsWith(piece) || !ipv4(piece)) return false
            groups += 2
        } else {
            if (!piece.matches(Regex("^[0-9A-Fa-f]{1,4}$"))) return false
            groups++
        }
    }
    return if (hasCompression) groups < 8 else groups == 8
}

class MockReportRepository {
    private val prettyJson = Json { prettyPrint = true }
    /** No network request, persistence or real event ID is generated. */
    fun preview(draft: ReportDraft): String = prettyJson.encodeToString(JsonObject.serializer(), draft.toSubmission())
}
