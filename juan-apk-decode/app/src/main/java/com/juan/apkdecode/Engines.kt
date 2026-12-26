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

/**
 * Finds balanced-brace JSON object/array fragments embedded in a larger blob of text, in a
 * single linear pass (no regex backtracking).
 *
 * The previous implementation (inherited from the original project) used a regex with a lazy,
 * bounded lookahead — `[\{\[](?=.{0,N}?"key":)` — evaluated at every '{' or '[' in the source
 * text. That is fine against a short, mostly-JSON document, but the text handed to this function
 * can be an entire DEX file's extracted string pool: hundreds of thousands of raw string
 * constants, a large fraction of which are array-type descriptors like
 * "[Ljava/lang/String;" — every one of those is a stray, unmatched '[' that is not JSON at all.
 * The regex engine had to re-scan up to N characters forward from *each* of those to conclude
 * there was no match, which is effectively O(stray brackets × N) and is almost certainly why a
 * large real-world APK (e.g. NeutroVPN) hung indefinitely during "Classifying results" instead
 * of completing or reporting zero profiles. This rewrite tracks bracket nesting with an explicit
 * stack in one O(n) pass instead, so it can't blow up this way regardless of how much stray
 * bracket-shaped noise is in the input.
 */
object JsonFragmentFinder {
    private val anchorKeys = setOf("Name", "ServerIPHost", "SlowDNSHost", "V2rayAddress", "ServerProtocol", "Servers")
    private const val MAX_RESULTS = 500
    private const val MAX_STACK_DEPTH = 50_000 // safety cap only; ordinary config JSON nests nowhere near this deep

    private class Frame(val openChar: Char, val start: Int) {
        var interesting = false
    }

    fun findJsonObjects(src: String): List<String> {
        val trimmed = src.trim()
        val results = mutableListOf<String>()
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) results.add(trimmed)

        val stack = ArrayDeque<Frame>()
        var inQuote = false
        var escaped = false
        var quoteStart = -1
        val n = src.length
        var i = 0
        while (i < n) {
            val c = src[i]
            if (inQuote) {
                when {
                    escaped -> escaped = false
                    c == '\\' -> escaped = true
                    c == '"' -> {
                        inQuote = false
                        // If this quoted span is one of our anchor keys and is actually used as
                        // a JSON key (next non-space char is ':'), mark its enclosing bracket.
                        val content = src.substring(quoteStart + 1, i)
                        if (content in anchorKeys) {
                            var j = i + 1
                            while (j < n && src[j].isWhitespace()) j++
                            if (j < n && src[j] == ':') {
                                stack.lastOrNull()?.interesting = true
                            }
                        }
                    }
                }
                i++
                continue
            }
            when (c) {
                '"' -> { inQuote = true; quoteStart = i }
                '{', '[' -> if (stack.size < MAX_STACK_DEPTH) stack.addLast(Frame(c, i))
                '}', ']' -> if (stack.isNotEmpty()) {
                    val top = stack.removeLast()
                    val expectedOpen = if (c == '}') '{' else '['
                    if (top.openChar == expectedOpen && top.interesting && results.size < MAX_RESULTS) {
                        results.add(src.substring(top.start, i + 1))
                    }
                }
            }
            i++
        }
        return results
    }
}

/** Engine 6: looks for evidence the app fetches its server list from a backend at runtime. */
object RemoteConfigEngine {
    private val urlPattern = Regex("(?i)https?://[A-Za-z0-9._%-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._%/?&=+#:@!$'()*;,~\\-]*)?")
    private val configHint = Regex("(?i)(?:getservers?|serverlist|fetchconfig|configurl|remoteconfig|/api/|/config|/servers?(?:\\.(?:php|json))?|updatecheck|vpn.?list|node.?list)")
    private val authHint = Regex("(?i)(?:authorization|api[_-]?key|bearer|x-api-key|oauth|token|login|signin|authenticate)")
    private val updateHint = Regex("(?i)(?:update|version|manifest|release|download)")
    private val authHostHint = Regex("(?i)(?:auth|login|oauth|identity|token)")
    private val ordinaryHostHint = Regex("(?i)(?:google-analytics|firebase|crashlytics|app-measurement|facebook|doubleclick|adservice|sentry|mixpanel|segment)")
    private val sdkHints = listOf(
        "FirebaseRemoteConfig" to "Firebase Remote Config SDK reference — no literal URL",
        "remote_config_defaults" to "Firebase Remote Config defaults resource",
        "firebase_remote_config" to "Firebase Remote Config SDK reference",
        "FirebaseFirestore" to "Cloud Firestore SDK reference",
        "cloud.firestore" to "Cloud Firestore SDK reference",
        "FirebaseDatabase" to "Firebase Realtime Database SDK reference",
        "DatabaseReference" to "Firebase Realtime Database SDK reference",
        "RemoteConfigComponent" to "Firebase Remote Config SDK reference"
    )

    /**
     * Discovers URL literals and classifies them using both URL path and nearby code/string
     * context. Discovery is static only: finding a URL is NOT proof of permission to call it.
     */
    fun findReferences(text: String): List<RemoteConfigReference> {
        val refs = LinkedHashMap<String, RemoteConfigReference>()
        for (m in urlPattern.findAll(text)) {
            val url = m.value.trimEnd('.', ',', ')', ']', '}', '\"', '\'')
            if (url.length > 300) continue
            val from = (m.range.first - 240).coerceAtLeast(0)
            val to = (m.range.last + 241).coerceAtMost(text.length)
            val context = text.substring(from, to)
            val host = runCatching { java.net.URI(url).host.orEmpty() }.getOrDefault("")
            val kind = when {
                configHint.containsMatchIn(url) || configHint.containsMatchIn(context) -> "Configuration API candidate — requires verification/authorization"
                updateHint.containsMatchIn(url) || updateHint.containsMatchIn(context) -> "Update service candidate — requires verification/authorization"
                authHint.containsMatchIn(context) || authHostHint.containsMatchIn(host) -> "Authentication service candidate — requires authorized login"
                ordinaryHostHint.containsMatchIn(host) -> "Ordinary application/analytics endpoint — not a server list"
                else -> "Ordinary or unverified application endpoint — not confirmed as VPN configuration"
            }
            refs.putIfAbsent(url, RemoteConfigReference(url, kind))
            if (refs.size >= 200) break
        }
        for ((marker, label) in sdkHints) {
            if (text.contains(marker, ignoreCase = true)) {
                refs.putIfAbsent(marker, RemoteConfigReference(marker, label))
            }
        }
        return refs.values.take(200).toList()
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

    // A reversed Java/Kotlin package name ("androidx.startup.InitializationProvider",
    // "android.permission.INTERNET") is dot-separated and ends in 2+ letters, so the original
    // hostPattern matched it just as happily as a real domain — in a DEX string pool, which is
    // overwhelmingly full of package/class names, that drowned the few genuine hostnames in noise
    // (see the NeutroVPN scan: "android.permission", "androidx.startup" reported as "hostnames").
    // Requiring the final label to be a real, registrable TLD filters almost all of that out,
    // since things like "permission", "startup", "messaging", "legacy" aren't TLDs.
    private val realTlds = setOf(
        "com", "net", "org", "io", "co", "info", "biz", "tv", "me", "cc", "app", "dev", "xyz",
        "tech", "online", "site", "store", "pro", "gov", "edu", "int", "mobi", "name", "pw",
        "top", "club", "link", "live", "world", "vip", "icu", "fun", "host", "space", "website",
        "press", "cloud", "network", "services", "solutions", "systems", "tools", "media",
        "digital", "agency", "us", "uk", "ke", "ng", "za", "in", "de", "ru", "cn", "jp", "fr",
        "br", "au", "ca", "id", "sg", "my", "ph", "vn", "tz", "ug", "gh"
    )

    private fun isRealLookingHost(host: String): Boolean {
        val lastDot = host.lastIndexOf('.')
        if (lastDot < 0) return false
        return host.substring(lastDot + 1).lowercase() in realTlds
    }

    fun hosts(source: String): List<String> = hostPattern.findAll(source).map { it.value.lowercase() }
        .filterNot { host -> ignoredHostSuffixes.any { host.endsWith(it) } }
        .filter { isRealLookingHost(it) }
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
