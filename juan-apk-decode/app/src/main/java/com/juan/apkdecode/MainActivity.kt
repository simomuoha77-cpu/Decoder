package com.juan.apkdecode

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.zip.ZipInputStream
import java.util.zip.ZipFile
import java.util.Enumeration
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream

class MainActivity : Activity() {
    private lateinit var output: TextView
    private var latestReport: String = "JUAN APK DECODE\\nChoose an APK, TXT or JSON file to begin."
    private val requestOpen = 4101
    private val requestSave = 4102

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.rgb(8, 11, 9)
        window.navigationBarColor = Color.rgb(8, 11, 9)
        buildUi()
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(22), dp(20), dp(16))
            setBackgroundColor(Color.rgb(8, 11, 9))
        }
        val title = TextView(this).apply {
            text = "JUAN APK DECODE"
            textSize = 25f; setTextColor(Color.WHITE); setTypeface(null, android.graphics.Typeface.BOLD)
        }
        val subtitle = TextView(this).apply {
            text = "Universal VPN profile extractor  •  APK / TXT / JSON"
            textSize = 13f; setTextColor(Color.rgb(32, 200, 120)); setPadding(0, dp(5), 0, dp(18))
        }
        root.addView(title)
        root.addView(subtitle)
        root.addView(actionButton("OPEN APK FILE", "APK"))
        root.addView(actionButton("OPEN TXT / JSON CONFIG", "TEXT"))
        val export = Button(this).apply {
            text = "EXPORT SERVER PROFILES"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(38, 48, 42))
            setOnClickListener {
                val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "application/json"
                    putExtra(Intent.EXTRA_TITLE, "juan-server-profiles.json")
                }
                startActivityForResult(intent, requestSave)
            }
        }
        root.addView(export, matchWrap())
        val label = TextView(this).apply {
            text = "ANALYSIS RESULTS"; textSize = 12f; setTextColor(Color.rgb(32, 200, 120))
            setPadding(0, dp(20), 0, dp(8))
        }
        root.addView(label)
        val scroll = ScrollView(this)
        output = TextView(this).apply {
            text = latestReport; textSize = 13f; setTextColor(Color.rgb(225, 232, 227))
            setPadding(dp(14), dp(14), dp(14), dp(14)); setBackgroundColor(Color.rgb(19, 25, 21))
            setTextIsSelectable(true)
        }
        scroll.addView(output)
        root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)
    }

    private fun actionButton(label: String, type: String) = Button(this).apply {
        text = label; setTextColor(Color.BLACK); setBackgroundColor(Color.rgb(32, 200, 120))
        setOnClickListener {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                this.type = if (type == "APK") "application/vnd.android.package-archive" else "*/*"
                if (type != "APK") putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("text/plain", "application/json", "application/*+json"))
            }
            startActivityForResult(intent, requestOpen)
        }
        layoutParams = matchWrap()
    }

    @Deprecated("Legacy document picker callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        when (requestCode) {
            requestOpen -> inspect(uri)
            requestSave -> contentResolver.openOutputStream(uri)?.bufferedWriter()?.use { it.write(latestReport) }
        }
    }

    private fun inspect(uri: Uri) {
        output.text = "Reading file…"
        Thread {
            val name = displayName(uri)
            val report = try {
                when {
                    name.endsWith(".apk", true) -> inspectApk(uri, name)
                    else -> inspectConfig(uri, name)
                }
            } catch (e: Exception) {
                "Analysis could not be completed.\\n${e.javaClass.simpleName}: ${e.message ?: "Unknown error"}"
            }
            runOnUiThread { latestReport = report; output.text = report }
        }.start()
    }

    private fun inspectConfig(uri: Uri, name: String): String {
        val text = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            ?: error("Cannot open selected file")
        val result = StringBuilder("JUAN APK DECODE — CONFIGURATION REPORT\\n")
        result.append("File: $name\\nSize: ${text.length} characters\\n\\n")
        val isJson = name.endsWith(".json", true) || text.trimStart().let { it.startsWith("{") || it.startsWith("[") }
        if (isJson) {
            try {
                val root: Any = if (text.trimStart().startsWith("[")) JSONArray(text) else JSONObject(text)
                val keys = linkedSetOf<String>()
                collectKeys(root, keys)
                result.append("Format: JSON (parsed successfully)\\n")
                result.append("Detected fields (${keys.size} unique):\\n")
                keys.take(180).forEach { key -> result.append(" • $key${if (isSensitive(key)) "  [VALUE HIDDEN]" else ""}\\n") }
                if (keys.size > 180) result.append("… additional fields omitted\\n")
                result.append("\\n")
            } catch (_: Exception) {
                result.append("Format: JSON-like / text (strict JSON parsing failed)\\n\\n")
            }
        } else result.append("Format: TXT / plain text\\n\\n")
        appendDetections(result, text)
        result.append("\\nSECURITY: Credential-like values are not printed in this report. Keep original configuration files private.")
        return result.toString()
    }

    private fun collectKeys(value: Any?, keys: MutableSet<String>) {
        when (value) {
            is JSONObject -> {
                val it = value.keys()
                while (it.hasNext()) { val key = it.next(); keys.add(key); collectKeys(value.opt(key), keys) }
            }
            is JSONArray -> for (i in 0 until value.length()) collectKeys(value.opt(i), keys)
        }
    }

    private fun inspectApk(uri: Uri, name: String): String {
        val temp = File(cacheDir, "inspection-${System.currentTimeMillis()}.apk")
        contentResolver.openInputStream(uri)?.use { input -> temp.outputStream().use { input.copyTo(it) } }
            ?: error("Cannot open APK")
        val sources = mutableListOf<String>()
        val entryNames = mutableListOf<String>()
        val failures = mutableListOf<String>()
        var dexCount = 0
        var scannedBytes = 0L
        var skippedLarge = 0
        try {
            // ZipFile reads entries independently. A corrupt compressed entry is recorded and
            // skipped instead of terminating the scan of every later APK entry.
            ZipFile(temp).use { apk ->
                val entries = apk.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    entryNames.add(entry.name)
                    try {
                        val limit = if (entry.name.matches(Regex("classes(\\d*)\\.dex"))) 48 * 1024 * 1024 else 10 * 1024 * 1024
                        val bytes = apk.getInputStream(entry).use { readBounded(it, limit) }
                        if (bytes == null) { skippedLarge++; continue }
                        scannedBytes += bytes.size
                        val isDex = entry.name.matches(Regex("classes(\\d*)\\.dex"))
                        if (isDex) dexCount++
                        if (entry.name.endsWith(".zip", true) || entry.name.endsWith(".jar", true) || entry.name.endsWith(".apk", true)) {
                            val nested = scanNestedArchive(bytes)
                            if (nested.isNotBlank()) sources.add(nested)
                        }
                        // Scan all entries for printable constants; decode structured text and
                        // compressed payloads for likely configuration-bearing files.
                        val strings = extractPrintableStrings(bytes)
                        if (isDex) sources.add(strings + "\n" + extractDexStrings(bytes).joinToString("\n"))
                        else if (isLikelyConfigEntry(entry.name) || looksStructured(bytes)) {
                            val decoded = decodeCandidate(bytes)
                            if (decoded.isNotBlank()) sources.add(decoded)
                            if (strings.isNotBlank()) sources.add(strings)
                        } else if (entry.name.startsWith("lib/") || entry.name.startsWith("res/")) {
                            if (strings.isNotBlank()) sources.add(strings)
                        }
                    } catch (e: Exception) {
                        failures.add("${entry.name}: ${e.javaClass.simpleName}")
                    }
                }
            }
            val profiles = extractProfiles(sources)
            val allText = sources.joinToString("\n")
            val out = StringBuilder()
            out.append("JUAN APK DECODE — STATIC SERVER CONFIGURATION ANALYSIS\n")
            out.append("Input: $name\nAPK entries: ${entryNames.size}\nDEX files scanned: $dexCount\n")
            out.append("Data scanned: ${scannedBytes / 1024} KB\nEntry failures: ${failures.size}\nOversized entries skipped: $skippedLarge\n")
            out.append("\nRecovered structured server profiles: ${profiles.length()}\n\n")
            if (profiles.length() > 0) {
                out.append(profiles.toString(2))
                out.append("\n\nEXPORT FORMAT: JSON array; source field names and values retained.\n")
            } else {
                out.append("NO COMPLETE STRUCTURED SERVER PROFILES RECOVERED\n")
                out.append("The scan did not identify a complete profile object. Candidate indicators below are not confirmed working server profiles.\n\n")
            }
            appendCandidateNetworkIndicators(out, allText)
            if (failures.isNotEmpty()) {
                out.append("\nENTRY READ ERRORS (scan continued):\n")
                failures.take(30).forEach { out.append(" • $it\n") }
                if (failures.size > 30) out.append(" • … ${failures.size - 30} more\n")
            }
            out.append("\nANALYSIS LIMITS: Static analysis only. No app code was installed or executed. Runtime-generated, remotely downloaded, or strongly encrypted configuration may not be recoverable from the APK alone. Credential values and private keys are not exported.\n")
            return out.toString()
        } finally { temp.delete() }
    }

    private fun scanNestedArchive(bytes: ByteArray): String {
        val found = StringBuilder()
        try {
            ZipInputStream(ByteArrayInputStream(bytes)).use { nested ->
                var entry = nested.nextEntry
                var count = 0
                while (entry != null && count++ < 500) {
                    if (!entry.isDirectory) {
                        try {
                            val content = readBounded(nested, 4 * 1024 * 1024)
                            if (content != null) {
                                if (entry.name.matches(Regex("classes(\\d*)\\.dex")))
                                    found.append(extractDexStrings(content).joinToString("\n")).append('\n')
                                else found.append(extractPrintableStrings(content)).append('\n')
                            }
                        } catch (_: Exception) { /* skip only the damaged nested entry */ }
                    }
                    try { nested.closeEntry() } catch (_: Exception) { break }
                    entry = try { nested.nextEntry } catch (_: Exception) { null }
                }
            }
        } catch (_: Exception) { /* not a readable nested ZIP */ }
        return found.toString()
    }

    private fun readBounded(input: java.io.InputStream, limit: Int): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16384)
        var total = 0
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > limit) return null
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun isLikelyConfigEntry(name: String): Boolean {
        val n = name.lowercase()
        return n.startsWith("assets/") || n.startsWith("res/raw/") ||
            listOf(".json", ".txt", ".conf", ".cfg", ".ovpn", ".xml", ".db", ".sqlite", ".properties", ".dat", ".bin", ".pb").any { n.endsWith(it) }
    }

    private fun looksStructured(bytes: ByteArray): Boolean {
        if (bytes.isEmpty()) return false
        val sample = String(bytes, 0, minOf(bytes.size, 8192), Charsets.ISO_8859_1)
        return sample.count { it == '{' || it == '}' || it == ':' || it == '=' } >= 3
    }

    // Extract printable ASCII and UTF-16LE runs from binary resources and native libraries.
    private fun extractPrintableStrings(bytes: ByteArray): String {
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

    private fun appendCandidateNetworkIndicators(out: StringBuilder, source: String) {
        val hostPattern = Regex("(?i)(?<![A-Z0-9_-])(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\\.)+[A-Z]{2,}(?![A-Z0-9_-])")
        val hosts = hostPattern.findAll(source).map { it.value.lowercase() }
            .filterNot { it.endsWith(".googleapis.com") || it.endsWith(".gstatic.com") || it.endsWith(".android.com") }
            .distinct().take(100).toList()
        val ips = Regex("(?<![0-9])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9])").findAll(source)
            .map { it.value }.filter { ip -> ip.split('.').all { it.toIntOrNull()?.let { n -> n in 0..255 } == true } }.distinct().take(100).toList()
        val ports = Regex("(?i)(?:port|remote|listen|server_port|sshport|sslport|udpport)[\\\"'\\s:=]+([0-9]{1,5})")
            .findAll(source).mapNotNull { it.groupValues[1].toIntOrNull() }.filter { it in 1..65535 }.distinct().take(80).toList()
        val payloadHints = Regex("(?i)(?:payload|http\\s*\\/\\s*1\\.[01]|host:\\s*|\\[crlf\\]|\\[lf\\]|\\[split\\]|sni)")
            .findAll(source).map { it.value }.distinct().take(30).toList()
        out.append("CANDIDATE NETWORK INDICATORS (not confirmed profiles):\n")
        out.append("Hostnames (${hosts.size}):\n"); hosts.forEach { out.append(" • $it\n") }
        out.append("IPv4 addresses (${ips.size}):\n"); ips.forEach { out.append(" • $it\n") }
        out.append("Context-labelled ports (${ports.size}): ${if (ports.isEmpty()) "none" else ports.joinToString(", ")}\n")
        out.append("Payload/SNI markers (${payloadHints.size}): ${if (payloadHints.isEmpty()) "none" else payloadHints.joinToString(", ")}\n")
        val protocols = listOf("OpenVPN", "SSH", "DNSTT", "Hysteria", "VLESS", "VMess", "WebSocket", "SlowDNS", "WireGuard", "UDP", "Trojan")
            .filter { source.contains(it, true) }
        out.append("Protocol labels: ${if (protocols.isEmpty()) "none detected" else protocols.distinct().joinToString(", ")}\n")
    }

    private fun readEntry(zip: ZipInputStream, limit: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val n = zip.read(buf)
            if (n < 0) break
            total += n
            if (total > limit) return ByteArray(0)
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun decodeCandidate(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val candidates = mutableListOf(String(bytes, Charsets.UTF_8))
        try { candidates.add(String(GZIPInputStream(ByteArrayInputStream(bytes)).use { it.readBytes() }, Charsets.UTF_8)) } catch (_: Exception) {}
        try { candidates.add(String(InflaterInputStream(ByteArrayInputStream(bytes)).use { it.readBytes() }, Charsets.UTF_8)) } catch (_: Exception) {}
        return candidates.filter { it.count { c -> c == '{' || c == '}' || c == ':' } >= 3 }.joinToString("\n")
    }

    // DEX string_ids -> string_data_item. This reads compiled string constants without executing app code.
    private fun extractDexStrings(b: ByteArray): List<String> {
        if (b.size < 112 || String(b, 0, 3, Charsets.US_ASCII) != "dex") return emptyList()
        fun u32(off: Int): Long = if (off < 0 || off + 4 > b.size) 0 else
            (b[off].toLong() and 255) or ((b[off+1].toLong() and 255) shl 8) or ((b[off+2].toLong() and 255) shl 16) or ((b[off+3].toLong() and 255) shl 24)
        val size = u32(56).toInt().coerceIn(0, 200000)
        val off = u32(60).toInt()
        if (off < 0 || off.toLong() + size.toLong() * 4 > b.size) return emptyList()
        val result = ArrayList<String>()
        for (i in 0 until size) {
            var p = u32(off + i * 4).toInt()
            if (p !in b.indices) continue
            // Skip ULEB128 UTF-16 length.
            var count = 0
            while (p < b.size && count++ < 5 && (b[p++].toInt() and 0x80) != 0) {}
            val begin = p
            while (p < b.size && b[p].toInt() != 0 && p - begin < 65536) p++
            if (p > begin) {
                val value = String(b, begin, p - begin, Charsets.UTF_8)
                if (value.length >= 3 && value.any { it.isLetter() }) result.add(value)
            }
        }
        return result
    }

    private fun extractProfiles(sources: List<String>): JSONArray {
        val found = LinkedHashMap<String, JSONObject>()
        val strong = setOf("serveriphost", "serverhost", "slowdnshost", "v2rayaddress", "v2rayhost", "openvpnconfig", "customcertificate", "serverprotocol")
        val profileKeys = setOf("name", "flag", "serveriphost", "serverhost", "servertype", "serverprotocol", "openvpntcpport", "openvpnudpport", "ssh_port", "sshport", "sslport", "slowdnshost", "slowdnskey", "v2rayprotocol", "v2rayuuid", "v2raypath", "v2rayproto", "h2pass", "serverinfo", "customcertificate", "ovpnuser", "ovpnpass", "udp_obfs", "udp_user", "default_cert", "isdefuser", "payload", "sni", "proxyport", "tunneltype", "bugdns", "v2rayconfig", "v2rayaddress", "v2rayport", "v2raynetwork", "route", "v2rayhost", "v2ray_is_sni", "v2raysni", "v2rayserverneed", "insecure")
        fun consider(obj: JSONObject) {
            val keys = obj.keys().asSequence().map { it.lowercase() }.toSet()
            if (keys.count { it in profileKeys } < 3 || keys.none { it in strong }) return
            val copy = JSONObject()
            val it = obj.keys()
            while (it.hasNext()) { val k = it.next(); copy.put(k, obj.opt(k)) }
            val identity = copy.optString("Name") + "|" + (copy.optString("ServerIPHost") + copy.optString("SlowDNSHost") + copy.optString("V2rayAddress"))
            found.putIfAbsent(identity, copy)
        }
        fun walk(v: Any?) {
            when (v) {
                is JSONObject -> { consider(v); val it = v.keys(); while (it.hasNext()) walk(v.opt(it.next())) }
                is JSONArray -> for (i in 0 until v.length()) walk(v.opt(i))
            }
        }
        for (src in sources) {
            // Parse complete JSON documents and JSON objects embedded in compiled string pools.
            val trimmed = src.trim()
            try { if (trimmed.startsWith("{") || trimmed.startsWith("[")) walk(if (trimmed.startsWith("[")) JSONArray(trimmed) else JSONObject(trimmed)) } catch (_: Exception) {}
            val starts = Regex("(?s)\\{(?=.{0,200000}?\\\"(?:Name|ServerIPHost|SlowDNSHost|V2rayAddress|ServerProtocol)\\\"\\s*:)")
            for (m in starts.findAll(src)) {
                var depth = 0; var quoted = false; var escaped = false; var end = -1
                for (i in m.range.first until minOf(src.length, m.range.first + 300000)) {
                    val c = src[i]
                    if (quoted) { if (escaped) escaped = false else if (c == '\\') escaped = true else if (c == '"') quoted = false }
                    else when (c) { '"' -> quoted = true; '{' -> depth++; '}' -> { depth--; if (depth == 0) { end = i + 1; break } } }
                }
                if (end > 0) try { walk(JSONObject(src.substring(m.range.first, end))) } catch (_: Exception) {}
            }
        }
        val array = JSONArray()
        found.values.forEach { array.put(it) }
        return array
    }

    private fun appendDetections(out: StringBuilder, source: String) {
        val protocols = listOf("OpenVPN", "SSH", "DNSTT", "Hysteria", "VLESS", "XHTTP", "WebSocket", "SlowDNS", "UDP")
        val found = protocols.filter { source.contains(it, true) }
        out.append("Protocols / indicators: ${if (found.isEmpty()) "No known protocol labels found" else found.joinToString(", ")}\\n")
        val hosts = Regex("(?i)(?<![A-Z0-9_-])(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\\.)+[A-Z]{2,}(?![A-Z0-9_-])")
            .findAll(source).map { it.value.lowercase() }.distinct().take(80).toList()
        out.append("Hostnames found (${hosts.size} shown):\\n")
        hosts.forEach { out.append(" • $it\\n") }
        val ips = Regex("(?<![0-9])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9])")
            .findAll(source).map { it.value }.distinct().take(80).toList()
        out.append("IPv4 strings found (${ips.size} shown):\\n")
        ips.forEach { out.append(" • $it\\n") }
        val ports = Regex("(?i)(?:port|listen|remote)[\\\"'\\s:=]+([0-9]{1,5})").findAll(source)
            .mapNotNull { it.groupValues.getOrNull(1)?.toIntOrNull() }.filter { it in 1..65535 }.distinct().take(60).toList()
        out.append("Port values found: ${if (ports.isEmpty()) "None identified" else ports.joinToString(", ")}\\n")
        val sensitiveKeys = listOf("password", "passwd", "token", "secret", "uuid", "privatekey", "h2pass", "slowdnskey", "certificate", "cert")
        val foundKeys = sensitiveKeys.filter { source.contains(it, true) }
        if (foundKeys.isNotEmpty()) out.append("Sensitive field labels detected (values hidden): ${foundKeys.joinToString(", ")}\\n")
    }

    private fun isSensitive(key: String) = listOf("pass", "password", "token", "secret", "uuid", "key", "cert", "auth", "user").any { key.contains(it, true) }

    private fun displayName(uri: Uri): String =
        contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) ?: "selected-file" else "selected-file"
        } ?: "selected-file"

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()
    private fun matchWrap() = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(9) }
}
