package com.juan.apkdecode

import org.json.JSONArray
import org.json.JSONObject

/**
 * Field names this tool knows how to recognise, taken from the reference export schema
 * ("MM TUNNEL_result (2).txt"). Field names are preserved exactly as found; nothing here
 * invents or renames a field.
 */
object ProfileSchema {
    // Fields that appear on an individual server/profile object.
    val SERVER_FIELDS = listOf(
        "Name", "Flag", "ServerIPHost", "ServerHost", "ServerType", "ServerProtocol", "ServerPort", "URI", "TunnelType",
        "V2rayAddress", "V2rayHost",
        "OpenVPNTCPPort", "OpenVPNUdpPort", "SSH_Port", "SSLPort", "isdefUser",
        "OVPNUser", "OVPNPass", "UDP_obfs", "UDP_user", "Default_cert",
        "CustomCertificate", "SlowDNSHost", "SlowDNSKey",
        "V2rayProtocol", "V2rayUUID", "V2rayPath", "V2rayProto", "H2pass", "ServerInfo"
    )
    val SERVER_FIELDS_LOWER = SERVER_FIELDS.map { it.lowercase() }.toSet()

    // A field whose presence is strong evidence this object is actually a server profile
    // and not some unrelated JSON blob that merely reuses a couple of common key names.
    val STRONG_HOST_FIELDS_LOWER = setOf(
        "serveriphost", "slowdnshost", "v2rayaddress", "v2rayhost", "serverhost"
    )

    // Fields that, together with a host field, make a profile "confirmed" rather than "partial".
    val REQUIRED_FOR_CONFIRMED_LOWER = setOf("name")

    // Root-wrapper keys seen alongside "Servers" in the reference file. Preserved verbatim
    // on export when present; never fabricated when absent.
    val ROOT_METADATA_FIELDS = listOf(
        "Version", "ReleaseNotes", "Telegram", "WhatsApp", "Facebook",
        "DefOVPNUser", "DefOVPNPass", "HysteriaUser", "HysteriaOBFS", "DefaultOVPNCert",
        "isTimerOn", "timetoadd", "Networks"
    )

    val SENSITIVE_KEY_HINTS = listOf(
        "pass", "password", "token", "secret", "uuid", "key", "cert", "auth", "user", "h2pass",
        "payload", "httpheaders", "requestdata", "customproxy"
    )

    fun isSensitiveKey(key: String) = SENSITIVE_KEY_HINTS.any { key.contains(it, ignoreCase = true) }
}

enum class ProfileStatus { CONFIRMED, PARTIAL }

/**
 * Template/placeholder values that show up in documentation, sample configs and unfilled
 * fields. A host matching one of these is never real — reporting it as a CONFIRMED remote
 * server would be fabricating a result from a dummy value, which this tool must not do.
 */
object PlaceholderValues {
    private val placeholderHosts = setOf(
        "0.0.0.0", "127.0.0.1", "localhost", "::", "::1",
        "0:0:0:0:0:0:0:0", "0:0:0:0:0:0:0:1",
        "example.com", "example.org", "example.net", "www.example.com",
        "yourserver.com", "your-server.com", "yourdomain.com", "your-domain.com",
        "server.com", "host.com", "test.com", "changeme", "change-me", "changeit",
        "placeholder", "dummy", "your_server_ip", "your-server-ip", "server_address",
        "serverip", "server-ip", "host", "hostname", "sample.com", "domain.com"
    )
    private val wrapped = Regex("^[\\[<{].*[]>}]$")

    fun isPlaceholderHost(host: String): Boolean {
        val h = host.trim().trim('"', '\'').lowercase()
        if (h.isBlank()) return true
        val unbracketed = h.removePrefix("[").substringBefore("]")
        val hostOnly = if (unbracketed.count { it == ':' } == 1 && unbracketed.substringAfter(':').toIntOrNull() != null)
            unbracketed.substringBefore(':') else unbracketed
        if (hostOnly in placeholderHosts) return true
        if (listOf(".example", ".example.com", ".example.org", ".example.net", ".invalid", ".test", ".localhost", ".local").any { hostOnly.endsWith(it) }) return true
        if (wrapped.matches(h)) return true
        if (hostOnly.startsWith("$") || hostOnly.startsWith("%")) return true
        return false
    }
}

/**
 * A share-link scheme like "ss://" or "wg://" is only a few characters long, and a DEX string
 * pool can hold 50,000+ unrelated strings (library boilerplate, obfuscated identifiers, base64
 * blobs). A short scheme prefix can coincidentally appear inside an unrelated string, and
 * java.net.URI will often still parse the remainder into *something* syntactically valid —
 * producing a "host" that was never a real server address at all, just noise that happened to
 * parse. This check raises the bar for what counts as a plausible host before it is reported as
 * a profile, the same way PlaceholderValues raises the bar for what counts as a real one.
 */
object HostPlausibility {
    private val ipv4 = Regex("^(\\d{1,3}\\.){3}\\d{1,3}$")
    private val domainLabel = Regex("^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

    fun isPlausibleHost(host: String): Boolean {
        val h = host.trim()
        if (h.isEmpty() || h.length > 253) return false
        // Every character must be an ordinary hostname/IP character; a single byte outside this
        // set (control characters, non-Latin script mixed in, punctuation other than . and -)
        // is a strong sign the match is decompiled noise, not a real address.
        if (!h.all { it.isLetterOrDigit() && it.code < 128 || it == '.' || it == '-' || it == ':' }) return false
        if (ipv4.matches(h)) return h.split('.').all { (it.toIntOrNull() ?: -1) in 0..255 }
        if (h.contains(':')) return true // bracket-stripped IPv6 literal; already URI-validated
        return h.split('.').all { it.isNotEmpty() && domainLabel.matches(it) }
    }

    /**
     * The host in a share link can be a syntactically ordinary-looking token (letters/digits
     * only — which coincidentally also describes a chunk of base64 data) even when the whole
     * match is decompiled noise. The URI's fragment (used as the profile's display "Name") is
     * percent-decoded as free-form UTF-8, so when the surrounding bytes were never really a
     * share link, that decode often produces mixed-script or control-character garbage even
     * though the host half happened to look fine. A real server name a person saved is, in
     * every observed case, either plain ASCII or a single consistent script (e.g. all Thai, all
     * Chinese) — never a short jumble mixing scripts with no vowel/consonant structure at all.
     * This rejects that specific, narrow class of garbage without rejecting genuine non-English
     * names.
     */
    // Use UnicodeBlock rather than UnicodeScript: UnicodeScript was added in API 24,
    // while this application supports API 23. Group the Japanese/CJK blocks so normal
    // names containing kanji, hiragana and katakana remain valid.
    private val cjkBlocks = setOf(
        Character.UnicodeBlock.CJK_UNIFIED_IDEOGRAPHS,
        Character.UnicodeBlock.CJK_UNIFIED_IDEOGRAPHS_EXTENSION_A,
        Character.UnicodeBlock.CJK_COMPATIBILITY_IDEOGRAPHS,
        Character.UnicodeBlock.HIRAGANA,
        Character.UnicodeBlock.KATAKANA,
        Character.UnicodeBlock.KATAKANA_PHONETIC_EXTENSIONS
    )

    fun isPlausibleName(name: String): Boolean {
        val n = name.trim()
        if (n.isEmpty()) return false
        if (n.any { it.isISOControl() }) return false
        val letters = n.filter { it.isLetter() }
        if (letters.length < 2) return true // too short to judge script-mixing; let it through
        val blocks = letters.map { Character.UnicodeBlock.of(it) }.toSet()
        // Letters in the same Unicode block are considered one writing system. CJK blocks
        // are normalized together because Japanese commonly mixes these blocks in one name.
        val meaningfulBlocks = blocks.map { if (it in cjkBlocks) Character.UnicodeBlock.CJK_UNIFIED_IDEOGRAPHS else it }.toSet()
        return meaningfulBlocks.size <= 1
    }
}

data class RecoveredProfile(
    val status: ProfileStatus,
    val fields: JSONObject,
    val missingFields: List<String>,
    val reason: String?,
    val sourceHint: String
)

/**
 * Walks parsed JSON fragments (from embedded JSON documents, decoded strings, decompressed
 * entries, or database rows) looking for objects that structurally match the server-profile
 * schema above. This is pattern recognition over already-parsed/decoded data, not guessing:
 * an object only becomes a profile when it actually carries the schema's field names.
 */
object ProfileClassifier {

    fun classify(obj: JSONObject, sourceHint: String): RecoveredProfile? {
        val keys = obj.keys().asSequence().toList()
        val keysLower = keys.map { it.lowercase() }.toSet()
        val matched = keysLower.count { it in ProfileSchema.SERVER_FIELDS_LOWER }
        val hasStrongHost = keysLower.any { it in ProfileSchema.STRONG_HOST_FIELDS_LOWER }
        if (matched < 3 || !hasStrongHost) return null

        val copy = JSONObject()
        for (k in keys) copy.put(k, obj.opt(k))

        val hostKey = keys.firstOrNull {
            it.lowercase() in ProfileSchema.STRONG_HOST_FIELDS_LOWER && copy.optString(it).isNotBlank() &&
                !PlaceholderValues.isPlaceholderHost(copy.optString(it)) && HostPlausibility.isPlausibleHost(copy.optString(it))
        } ?: keys.firstOrNull { it.lowercase() in ProfileSchema.STRONG_HOST_FIELDS_LOWER && copy.optString(it).isNotBlank() }
            ?: keys.firstOrNull { it.lowercase() in ProfileSchema.STRONG_HOST_FIELDS_LOWER }
        val hostValue = hostKey?.let { copy.optString(it, "") } ?: ""
        val nameKey = keys.firstOrNull { it.equals("Name", true) }
        val nameValue = nameKey?.let { copy.optString(it, "") } ?: ""

        val missing = mutableListOf<String>()
        if (hostValue.isBlank()) missing.add(hostKey ?: "ServerIPHost")
        else if (PlaceholderValues.isPlaceholderHost(hostValue) || !HostPlausibility.isPlausibleHost(hostValue)) {
            missing.add("${hostKey ?: "ServerIPHost"} (placeholder/invalid value: $hostValue)")
        }
        if (nameValue.isBlank() || nameValue.equals("null", true)) missing.add("Name")

        val protocolKeys = setOf("serverprotocol", "v2rayprotocol", "v2rayproto", "tunneltype")
        val portKeys = setOf("serverport", "openvpntcpport", "openvpnudpport", "ssh_port", "sslport")
        val hasProtocol = keys.any { key ->
            key.lowercase() in protocolKeys && copy.optString(key).isNotBlank() &&
                copy.optString(key).lowercase() !in setOf("null", "unknown", "none", "-", "placeholder")
        }
        val declaredPortKeys = keys.filter { it.lowercase() in portKeys }
        val hasValidPort = declaredPortKeys.any { key ->
            val port = copy.optString(key).trim().toIntOrNull()
            port != null && port in 1..65535
        }
        // A protocol is essential. If the export declares one or more port fields, at
        // least one must be valid; some V2Ray exports identify the endpoint by address
        // and UUID and omit a separate port field entirely.
        if (!hasProtocol) missing.add("non-empty protocol")
        if (declaredPortKeys.isNotEmpty() && !hasValidPort) {
            missing.add("valid port (1–65535)")
        }

        // A schema-complete record must also carry the protocol's essential identity/auth fields.
        // Multi-protocol exports may contain more than one protocol field, so inspect all of them.
        val protocolText = keys.filter { it.lowercase() in protocolKeys }
            .joinToString(" ") { copy.optString(it).uppercase() }
        fun hasAnyValue(names: Set<String>): Boolean = keys.any { key ->
            key.lowercase() in names && copy.optString(key).isNotBlank() && !copy.optString(key).equals("null", true)
        }
        val hasValidUuid = keys.any { key ->
            key.lowercase() in setOf("v2rayuuid", "uuid", "id") &&
                Regex("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
                    .matches(copy.optString(key).trim())
        }
        val passwordKeys = setOf("password", "pass", "trojanpassword", "trojanpass", "sspassword", "shadowsockspassword", "ssh_password", "ovpnpass")
        val publicKeyKeys = setOf("publickey", "serverpublickey", "peerpublickey")
        val sshUserKeys = setOf("ssh_user", "ssh_username", "username", "user")
        val sshAuthKeys = setOf("ssh_password", "sshpass", "ssh_key", "privatekey", "password", "pass")
        if ((protocolText.contains("VLESS") || protocolText.contains("VMESS")) && !hasValidUuid) {
            missing.add("VLESS/VMess UUID")
        }
        if (protocolText.contains("TROJAN") && !hasAnyValue(passwordKeys)) missing.add("Trojan password")
        if ((protocolText.contains("SHADOWSOCKS") || Regex("(^|[^A-Z])SS([^A-Z]|$)").containsMatchIn(protocolText)) && !hasAnyValue(passwordKeys)) {
            missing.add("Shadowsocks password")
        }
        if (protocolText.contains("WIREGUARD") && !hasAnyValue(publicKeyKeys)) missing.add("WireGuard peer public key")
        if (protocolText.contains("SSH") && (!hasAnyValue(sshUserKeys) || !hasAnyValue(sshAuthKeys))) {
            missing.add("SSH username and password/private key")
        }

        val status = if (missing.isEmpty()) ProfileStatus.CONFIRMED else ProfileStatus.PARTIAL
        val reason = if (status == ProfileStatus.PARTIAL)
            "Missing or empty: ${missing.joinToString(", ")}" else null

        return RecoveredProfile(status, copy, missing, reason, sourceHint)
    }

    // A defensive cap: if an embedded or decoded blob produces an implausible number of distinct
    // "profiles" (most likely overlapping/duplicated template text rather than real distinct
    // servers), stop growing the result set rather than let memory and later JSON/report
    // building scale without bound.
    private const val MAX_PROFILES = 4000

    /** Recursively walks a JSON value, classifying every object encountered. */
    fun walk(value: Any?, sourceHint: String, out: MutableMap<String, RecoveredProfile>) {
        if (out.size >= MAX_PROFILES) return
        when (value) {
            is JSONObject -> {
                classify(value, sourceHint)?.let { profile ->
                    val id = identity(profile.fields)
                    val existing = out[id]
                    // Prefer a confirmed profile over a partial one found elsewhere, and prefer
                    // the one with more populated fields when status ties.
                    if (existing == null ||
                        (existing.status != ProfileStatus.CONFIRMED && profile.status == ProfileStatus.CONFIRMED) ||
                        (existing.status == profile.status && profile.fields.length() > existing.fields.length())
                    ) out[id] = profile
                }
                val it = value.keys()
                while (it.hasNext()) walk(value.opt(it.next()), sourceHint, out)
            }
            is JSONArray -> for (i in 0 until value.length()) walk(value.opt(i), sourceHint, out)
        }
    }

    private fun identity(obj: JSONObject): String {
        val name = obj.optString("Name", "")
        val host = obj.optString("ServerIPHost", obj.optString("SlowDNSHost", obj.optString("V2rayAddress", obj.optString("V2rayHost", obj.optString("ServerHost", "")))))
        val uuid = obj.optString("V2rayUUID", "")
        return "$name|$host|$uuid"
    }

    /**
     * Finds the export wrapper even when a text file has a bot banner or other text before
     * the JSON document. The previous startsWith("{") check silently dropped root metadata
     * for exactly this common .txt export format, although nested server objects were found.
     */
    fun findRootWrapper(text: String): JSONObject? {
        for (fragment in JsonFragmentFinder.findJsonObjects(text)) {
            try {
                val obj = JSONObject(fragment)
                if (obj.opt("Servers") is JSONArray) return obj
            } catch (_: Exception) { /* try the next balanced JSON fragment */ }
        }
        return null
    }

    /** Recursively redact credential-like values, including values nested in cert/config JSON. */
    fun redactValue(key: String, value: Any?): Any? {
        if (ProfileSchema.isSensitiveKey(key)) return "[VALUE HIDDEN]"
        return when (value) {
            is JSONObject -> redacted(value)
            is JSONArray -> {
                val out = JSONArray()
                for (i in 0 until value.length()) out.put(redactValue("", value.opt(i)))
                out
            }
            else -> value
        }
    }

    fun redacted(obj: JSONObject): JSONObject {
        val out = JSONObject()
        val it = obj.keys()
        while (it.hasNext()) {
            val k = it.next()
            out.put(k, redactValue(k, obj.opt(k)))
        }
        return out
    }
}

/** A reference/API endpoint found in the APK that looks like it supplies VPN config remotely. */
data class RemoteConfigReference(val value: String, val kind: String)

/** A table/column pair found in an embedded SQLite database that looks configuration-related. */
data class DbFinding(val table: String, val rowCount: Int, val matchedColumns: List<String>)


/** A tweak is separate from a server. COMPLETE describes recovered values, not a working connection. */
enum class TweakRecoveryStatus { COMPLETE, PARTIAL, TEMPLATE }
data class RecoveredTweak(
    val fields: JSONObject,
    val sourceHint: String,
    val status: TweakRecoveryStatus,
    val protocolAssociation: String?
)

object TweakClassifier {
    private val tweakKeys = setOf(
        "payload", "payloadtext", "custompayload", "sni", "snihost", "bughost", "bug_host",
        "customproxy", "proxyhost", "hostheader", "request", "requestdata", "tweak", "tweakname",
        "tweakcontent", "httpmethod", "frontinghost", "wspath", "websocketpath", "tlssettings",
        "tlsversion", "allowinsecure", "httpheaders", "dnsserver", "dns", "ssh_host", "ssh_port",
        "proxytype", "proxyport", "tls", "websocket", "ws_path"
    )
    private const val MAX_TWEAKS = 2000

    fun walk(value: Any?, sourceHint: String, out: MutableMap<String, RecoveredTweak>) {
        if (out.size >= MAX_TWEAKS) return
        when (value) {
            is JSONObject -> {
                val keys = value.keys().asSequence().toList()
                val hasTweakData = keys.any { it.lowercase() in tweakKeys }
                val name = listOf("Name", "name", "Title", "title", "label", "tweakName", "tweak_name").firstNotNullOfOrNull { k ->
                    value.optString(k).takeIf { it.isNotBlank() && it != "null" }
                }
                if (hasTweakData) {
                    val copy = JSONObject()
                    keys.forEach { k -> copy.put(k, value.opt(k)) }
                    val tweakValues = keys.filter { it.lowercase() in tweakKeys }.map { value.opt(it) }
                    val templatePattern = Regex("%(?:[0-9]+\\$)?[sdif]|\\$\\{[^}]+}|\\{\\{[^}]+}}|\\[(?:host|sni|bughost|crlf|split)\\]", RegexOption.IGNORE_CASE)
                    val hasTemplate = tweakValues.any { item -> item is String && templatePattern.containsMatchIn(item) }
                    val hasEmpty = tweakValues.any { item -> item == null || item.toString().isBlank() || item.toString().equals("null", true) }
                    val status = when { hasTemplate -> TweakRecoveryStatus.TEMPLATE; hasEmpty -> TweakRecoveryStatus.PARTIAL; else -> TweakRecoveryStatus.COMPLETE }
                    val protocolAssociation = keys.firstOrNull { it.lowercase() in setOf("serverprotocol", "protocol", "tunneltype", "v2rayprotocol", "v2rayproto") }
                        ?.let { value.optString(it).takeIf { protocol -> protocol.isNotBlank() && !protocol.equals("null", true) } }
                    val id = "${name ?: "unnamed"}|${sourceHint}|${copy.toString().hashCode()}"
                    if (!out.containsKey(id)) out[id] = RecoveredTweak(copy, sourceHint, status, protocolAssociation)
                }
                keys.forEach { walk(value.opt(it), sourceHint, out) }
            }
            is JSONArray -> for (i in 0 until value.length()) walk(value.opt(i), sourceHint, out)
        }
    }
}
