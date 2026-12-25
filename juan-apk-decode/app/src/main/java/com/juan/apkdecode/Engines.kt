package com.juan.apkdecode

import android.util.Base64

/**
 * Engine B: reads the compiled string pool of a classes*.dex file. This is a direct read of
 * string_ids -> string_data_item, i.e. every string literal the compiler baked into the DEX,
 * including JSON keys, hostnames, and field names referenced by the app's code. It is NOT a
 * bytecode disassembler: values that are built only at runtime (e.g. by concatenating strings
 * or fetching from a server) will not appear here, and this engine does not claim otherwise.
 */
object DexEngine {
    fun extractStrings(b: ByteArray): List<String> {
        if (b.size < 112 || String(b, 0, 3, Charsets.US_ASCII) != "dex") return emptyList()
        fun u32(off: Int): Long = if (off < 0 || off + 4 > b.size) 0 else
            (b[off].toLong() and 255) or ((b[off + 1].toLong() and 255) shl 8) or
                ((b[off + 2].toLong() and 255) shl 16) or ((b[off + 3].toLong() and 255) shl 24)

        val size = u32(56).toInt().coerceIn(0, 300000)
        val off = u32(60).toInt()
        if (off < 0 || off.toLong() + size.toLong() * 4 > b.size) return emptyList()
        val result = ArrayList<String>(size)
        for (i in 0 until size) {
            var p = u32(off + i * 4).toInt()
            if (p !in b.indices) continue
            var count = 0
            while (p < b.size && count++ < 5 && (b[p++].toInt() and 0x80) != 0) { /* skip ULEB128 length */ }
            val begin = p
            while (p < b.size && b[p].toInt() != 0 && p - begin < 65536) p++
            if (p > begin) {
                val value = try { String(b, begin, p - begin, Charsets.UTF_8) } catch (_: Exception) { "" }
                if (value.length >= 3 && value.any { it.isLetter() }) result.add(value)
            }
        }
        return result
    }

    /**
     * Correlates the string pool against the schema field names to report, as a count only
     * (never as a confirmed profile), how many DEX files contain enough of the schema's field
     * names together to look like a data-model class for server profiles. This is string
     * co-occurrence evidence, not verified data flow.
     */
    fun schemaFieldHitCount(strings: List<String>): Int =
        strings.map { it.lowercase() }.count { it in ProfileSchema.SERVER_FIELDS_LOWER }
}

/** Engine D (part 1): printable ASCII and UTF-16LE string runs from arbitrary binary data. */
object PrintableStringEngine {
    fun extract(bytes: ByteArray): String {
        val out = StringBuilder()
        var i = 0
        while (i < bytes.size) {
            val start = i
            while (i < bytes.size && (bytes[i].toInt() and 255) in 32..126) i++
            if (i - start >= 4) out.append(String(bytes, start, i - start, Charsets.US_ASCII)).append('\n')
            i = maxOf(i + 1, start + 1)
        }
        i = 0
        while (i + 1 < bytes.size) {
            val start = i
            while (i + 1 < bytes.size && (bytes[i].toInt() and 255) in 32..126 && bytes[i + 1].toInt() == 0) i += 2
            if (i - start >= 8) out.append(String(bytes, start, i - start, Charsets.UTF_16LE)).append('\n')
            i = maxOf(i + 2, start + 2)
        }
        return out.toString()
    }
}

/**
 * Engine D (part 2): finds Base64 and hexadecimal runs inside already-extracted text/strings and
 * decodes them when the decoded result looks like structured configuration (JSON-ish, or
 * containing recognised schema field names). A decoded blob is appended as candidate text for
 * the profile classifier to examine — it is never itself treated as a confirmed profile.
 */
object EncodingEngine {
    private val base64Pattern = Regex("[A-Za-z0-9+/_-]{24,}={0,2}")
    private val hexPattern = Regex("(?:[0-9a-fA-F]{2}){16,}")

    fun findEncodedPayloads(text: String): String {
        val out = StringBuilder()
        var base64Checked = 0
        for (m in base64Pattern.findAll(text)) {
            if (base64Checked++ > 400) break
            val token = m.value
            val decoded = tryDecodeBase64(token) ?: continue
            if (looksConfigRelated(decoded)) out.append(decoded).append('\n')
        }
        var hexChecked = 0
        for (m in hexPattern.findAll(text)) {
            if (hexChecked++ > 200) break
            val decoded = tryDecodeHex(m.value) ?: continue
            if (looksConfigRelated(decoded)) out.append(decoded).append('\n')
        }
        return out.toString()
    }

    private fun looksConfigRelated(decoded: String): Boolean {
        if (decoded.count { it == '{' || it == '}' || it == ':' } >= 3) return true
        val lower = decoded.lowercase()
        return ProfileSchema.SERVER_FIELDS_LOWER.any { lower.contains(it) }
    }

    private fun tryDecodeBase64(token: String): String? {
        return try {
            val normalized = token.replace('-', '+').replace('_', '/')
            val padded = normalized.padEnd((normalized.length + 3) / 4 * 4, '=')
            val bytes = Base64.decode(padded, Base64.DEFAULT)
            val text = String(bytes, Charsets.UTF_8)
            if (text.isNotBlank() && text.none { it.code < 9 }) text else null
        } catch (_: Exception) { null }
    }

    private fun tryDecodeHex(token: String): String? {
        return try {
            val bytes = ByteArray(token.length / 2) { i ->
                ((Character.digit(token[i * 2], 16) shl 4) + Character.digit(token[i * 2 + 1], 16)).toByte()
            }
            val text = String(bytes, Charsets.UTF_8)
            if (text.isNotBlank() && text.none { it.code < 9 }) text else null
        } catch (_: Exception) { null }
    }
}

/** Finds balanced-brace JSON object/array fragments embedded in a larger blob of text. */
object JsonFragmentFinder {
    private val anchor = Regex(
        "(?s)[\\{\\[](?=.{0,300000}?\"(?:Name|ServerIPHost|SlowDNSHost|V2rayAddress|ServerProtocol|Servers)\"\\s*:)"
    )

    fun findJsonObjects(src: String): List<String> {
        val trimmed = src.trim()
        val results = mutableListOf<String>()
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) results.add(trimmed)
        for (m in anchor.findAll(src)) {
            val openChar = src[m.range.first]
            val closeChar = if (openChar == '{') '}' else ']'
            var depth = 0
            var quoted = false
            var escaped = false
            var end = -1
            val limit = minOf(src.length, m.range.first + 400000)
            for (i in m.range.first until limit) {
                val c = src[i]
                if (quoted) {
                    if (escaped) escaped = false
                    else if (c == '\\') escaped = true
                    else if (c == '"') quoted = false
                    continue
                }
                when (c) {
                    '"' -> quoted = true
                    openChar -> depth++
                    closeChar -> { depth--; if (depth == 0) { end = i + 1; break } }
                }
            }
            if (end > 0) results.add(src.substring(m.range.first, end))
        }
        return results
    }
}

/** Engine 6: looks for evidence the app fetches its server list from a backend at runtime. */
object RemoteConfigEngine {
    private val urlPattern = Regex("(?i)https?://[A-Za-z0-9._%-]+(?:/[A-Za-z0-9._%/\\-]*)*")
    private val apiHintPattern = Regex(
        "(?i)(?:getservers?|serverlist|fetchconfig|configurl|remoteconfig|/api/|/config|/servers?\\.(?:php|json)|updatecheck)"
    )
    private val authHintPattern = Regex("(?i)authorization|api[_-]?key|bearer|x-api-key")

    fun findReferences(text: String): List<RemoteConfigReference> {
        val refs = LinkedHashMap<String, RemoteConfigReference>()
        for (m in urlPattern.findAll(text)) {
            val url = m.value
            if (url.length > 300) continue
            val looksConfig = apiHintPattern.containsMatchIn(url) ||
                listOf(".json", ".php", "config", "server").any { url.contains(it, true) }
            val kind = when {
                authHintPattern.containsMatchIn(url) -> "authenticated API endpoint"
                looksConfig -> "likely configuration/server-list endpoint"
                else -> "network endpoint (purpose unclear)"
            }
            if (looksConfig) refs.putIfAbsent(url, RemoteConfigReference(url, kind))
        }
        return refs.values.take(100).toList()
    }
}

/** Candidate (unconfirmed) network indicators, reported separately from confirmed profiles. */
object CandidateIndicators {
    private val hostPattern = Regex(
        "(?i)(?<![A-Z0-9_-])(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\\.)+[A-Z]{2,}(?![A-Z0-9_-])"
    )
    private val ipPattern = Regex("(?<![0-9])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9])")
    private val portPattern = Regex(
        "(?i)(?:port|remote|listen|server_port|sshport|sslport|udpport)[\"'\\s:=]+([0-9]{1,5})"
    )
    private val ignoredHostSuffixes = listOf(".googleapis.com", ".gstatic.com", ".android.com", ".crashlytics.com", ".google.com")

    fun hosts(source: String): List<String> = hostPattern.findAll(source).map { it.value.lowercase() }
        .filterNot { host -> ignoredHostSuffixes.any { host.endsWith(it) } }
        .distinct().take(150).toList()

    fun ips(source: String): List<String> = ipPattern.findAll(source).map { it.value }
        .filter { ip -> ip.split('.').all { part -> part.toIntOrNull()?.let { it in 0..255 } == true } }
        .distinct().take(150).toList()

    fun ports(source: String): List<Int> = portPattern.findAll(source)
        .mapNotNull { it.groupValues[1].toIntOrNull() }.filter { it in 1..65535 }.distinct().take(100).toList()

    fun protocols(source: String): List<String> =
        listOf("OpenVPN", "SSH", "DNSTT", "Hysteria", "VLESS", "VMess", "WebSocket", "SlowDNS", "WireGuard", "UDP", "Trojan", "XHTTP")
            .filter { source.contains(it, true) }
}
