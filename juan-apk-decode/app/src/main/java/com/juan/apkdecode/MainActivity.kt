package com.juan.apkdecode

import android.app.Activity
import android.app.AlertDialog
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
import java.util.zip.ZipException
import java.util.zip.ZipFile

class MainActivity : Activity() {
    private lateinit var output: TextView
    private var latestReport: String = "JUAN APK DECODE\nChoose an APK, TXT or JSON file to begin."
    private val requestOpen = 4101
    private val requestSave = 4102
    private var pendingExportJson = false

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
            text = "APK inspector  •  TXT / JSON parser"
            textSize = 13f; setTextColor(Color.rgb(32, 200, 120)); setPadding(0, dp(5), 0, dp(18))
        }
        root.addView(title)
        root.addView(subtitle)
        root.addView(actionButton("OPEN APK FILE", "APK"))
        root.addView(actionButton("OPEN TXT / JSON CONFIG", "TEXT"))
        val export = Button(this).apply {
            text = "EXPORT REPORT"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(38, 48, 42))
            setOnClickListener {
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Export analysis report")
                    .setItems(arrayOf("Text report (.txt)", "JSON report (.json)")) { _, which ->
                        pendingExportJson = which == 1
                        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = if (pendingExportJson) "application/json" else "text/plain"
                            putExtra(Intent.EXTRA_TITLE, if (pendingExportJson) "juan-apk-decode-report.json" else "juan-apk-decode-report.txt")
                        }
                        startActivityForResult(intent, requestSave)
                    }
                    .show()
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
            requestSave -> contentResolver.openOutputStream(uri)?.bufferedWriter()?.use { writer ->
                val content = if (pendingExportJson) JSONObject()
                    .put("application", "JUAN APK DECODE")
                    .put("generatedAt", System.currentTimeMillis())
                    .put("report", latestReport)
                    .toString(2) else latestReport
                writer.write(content)
            }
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
                "Analysis could not be completed.\n${e.javaClass.simpleName}: ${e.message ?: "Unknown error"}"
            }
            runOnUiThread { latestReport = report; output.text = report }
        }.start()
    }

    private fun inspectConfig(uri: Uri, name: String): String {
        val text = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            ?: error("Cannot open selected file")
        val result = StringBuilder("JUAN APK DECODE — CONFIGURATION REPORT\n")
        result.append("File: $name\nSize: ${text.length} characters\n\n")
        val isJson = name.endsWith(".json", true) || text.trimStart().let { it.startsWith("{") || it.startsWith("[") }
        if (isJson) {
            try {
                val root: Any = if (text.trimStart().startsWith("[")) JSONArray(text) else JSONObject(text)
                val keys = linkedSetOf<String>()
                collectKeys(root, keys)
                result.append("Format: JSON (parsed successfully)\n")
                result.append("Detected fields (${keys.size} unique):\n")
                keys.take(180).forEach { key -> result.append(" • $key${if (isSensitive(key)) "  [VALUE HIDDEN]" else ""}\n") }
                if (keys.size > 180) result.append("… additional fields omitted\n")
                result.append("\n")
            } catch (_: Exception) {
                result.append("Format: JSON-like / text (strict JSON parsing failed)\n\n")
            }
        } else result.append("Format: TXT / plain text\n\n")
        appendStructuredProfiles(result, text)
        appendDetections(result, text)
        result.append("\nSECURITY: Credential-like values are hidden in profile output. Keep original configuration files private.")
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
        try {
            contentResolver.openInputStream(uri)?.use { input ->
                temp.outputStream().buffered().use { output -> input.copyTo(output) }
            } ?: error("Cannot open APK")

            val out = StringBuilder("JUAN APK DECODE — APK INSPECTION REPORT\nFile: $name\nSize: ${temp.length()} bytes\n\n")
            @Suppress("DEPRECATION")
            val info = packageManager.getPackageArchiveInfo(
                temp.absolutePath,
                PackageManager.GET_ACTIVITIES or PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS
            )
            if (info != null) {
                out.append("PACKAGE INFORMATION\n")
                out.append("Package: ${info.packageName}\nVersion: ${info.versionName ?: "Unknown"}\nVersion code: ${if (android.os.Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode}\n")
                if (android.os.Build.VERSION.SDK_INT >= 24) {
                    out.append("Minimum SDK: ${info.applicationInfo?.minSdkVersion?.toString() ?: "Unknown"}\nTarget SDK: ${info.applicationInfo?.targetSdkVersion?.toString() ?: "Unknown"}\n")
                }
                val perms = info.requestedPermissions?.toList().orEmpty()
                out.append("\nDECLARED PERMISSIONS (${perms.size})\n")
                perms.take(150).forEach { out.append(" • $it\n") }
                if (perms.size > 150) out.append(" • Additional permissions omitted\n")
                val activities = info.activities?.mapNotNull { it.name }.orEmpty()
                out.append("\nACTIVITIES (${activities.size})\n")
                activities.take(100).forEach { out.append(" • $it\n") }
                val services = info.services?.mapNotNull { it.name }.orEmpty()
                out.append("\nSERVICES (${services.size})\n")
                services.take(100).forEach { out.append(" • $it\n") }
                val receivers = info.receivers?.mapNotNull { it.name }.orEmpty()
                out.append("\nRECEIVERS (${receivers.size})\n")
                receivers.take(100).forEach { out.append(" • $it\n") }
            } else {
                out.append("PACKAGE INFORMATION\nAndroid could not decode package metadata. The archive may still contain inspectable files.\n")
            }

            val names = mutableListOf<String>()
            val strings = StringBuilder()
            val entryErrors = mutableListOf<String>()
            var totalUncompressed = 0L
            ZipFile(temp).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    names.add(entry.name)
                    if (entry.size > 2_000_000L) continue
                    val relevant = entry.name.startsWith("assets/") ||
                        entry.name.endsWith(".xml", true) || entry.name.endsWith(".json", true) ||
                        entry.name.endsWith(".txt", true) || entry.name.endsWith(".properties", true) ||
                        entry.name.endsWith(".cfg", true) || entry.name.endsWith(".conf", true)
                    if (!relevant) continue
                    try {
                        zip.getInputStream(entry).use { stream ->
                            val bytes = readLimited(stream, 2_000_000)
                            if (bytes.size <= 2_000_000) {
                                totalUncompressed += bytes.size
                                strings.append(String(bytes, Charsets.UTF_8)).append('\n')
                            } else {
                                entryErrors.add("${entry.name}: skipped (over 2 MB inspection limit)")
                            }
                        }
                    } catch (e: Exception) {
                        // A damaged compressed entry must not prevent inspection of the rest of the APK.
                        entryErrors.add("${entry.name}: ${e.javaClass.simpleName} — ${e.message ?: "read failed"}")
                    }
                }
            }

            out.append("\nARCHIVE CONTENTS (${names.size} files)\n")
            listOf("AndroidManifest.xml", "classes.dex", "assets/", "res/", "lib/", "META-INF/").forEach { token ->
                val count = names.count { if (token.endsWith("/")) it.startsWith(token) else it == token || (token == "classes.dex" && Regex("classes[0-9]*\\.dex").matches(it)) }
                out.append(" • $token : $count\n")
            }
            out.append("\nFILE LIST (first 250)\n")
            names.take(250).forEach { out.append(" • $it\n") }
            if (names.size > 250) out.append(" • ${names.size - 250} more files omitted\n")

            out.append("\nEXTRACTED SERVER PROFILES\n")
            appendStructuredProfiles(out, strings.toString())
            out.append("\nEMBEDDED CONFIGURATION INDICATORS (SUPPORTING EVIDENCE ONLY)\n")
            appendDetections(out, strings.toString())
            out.append("\nReadable text scanned: $totalUncompressed bytes\n")
            if (entryErrors.isNotEmpty()) {
                out.append("\nENTRY READ WARNINGS (${entryErrors.size})\n")
                entryErrors.take(40).forEach { out.append(" • $it\n") }
                if (entryErrors.size > 40) out.append(" • Additional warnings omitted\n")
            }
            out.append("\nLIMITATIONS\nThis is static inspection. Android binary XML, compiled DEX instructions, encrypted values and obfuscated data are not fully decompiled. No imported app code is executed. A damaged ZIP entry is reported separately so other readable entries can still be inspected.")
            return out.toString()
        } catch (e: ZipException) {
            return "APK ARCHIVE ERROR\nThe selected file is not a readable ZIP/APK archive, or its central directory is damaged.\n${e.javaClass.simpleName}: ${e.message ?: "Invalid archive"}\n\nTry selecting the original APK again. If it is incomplete or corrupted, obtain a fresh copy."
        } finally {
            temp.delete()
        }
    }

    private fun readLimited(input: java.io.InputStream, limit: Int): ByteArray {
        val output = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (output.size() <= limit) {
            val remaining = limit + 1 - output.size()
            val count = input.read(buffer, 0, minOf(buffer.size, remaining))
            if (count < 0) break
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }


    /** Finds complete JSON objects embedded in text and keeps only objects that look like
     * server profiles. It deliberately does not turn arbitrary hostnames/JS tokens into profiles. */
    private fun appendStructuredProfiles(out: StringBuilder, source: String) {
        val profiles = linkedMapOf<String, JSONObject>()
        val profileKeys = setOf(
            "name", "info", "payload", "proxyport", "sni", "defaultproxy", "customproxy",
            "v2rayconfig", "tunneltype", "bugdns", "uri", "v2rayaddress", "v2rayport",
            "v2raynetwork", "route", "v2rayhost", "v2ray_is_sni", "v2raysni",
            "v2rayserverneed", "insecure", "protocol", "host", "server", "port"
        )
        val candidates = mutableListOf<JSONObject>()
        val objectStarts = mutableListOf<Int>()
        var depth = 0
        var quoted = false
        var escaped = false
        for (i in source.indices) {
            val ch = source[i]
            if (quoted) {
                if (escaped) escaped = false
                else if (ch == '\\') escaped = true
                else if (ch == '"') quoted = false
                continue
            }
            if (ch == '"') { quoted = true; continue }
            if (ch == '{') {
                objectStarts.add(i)
                depth++
            } else if (ch == '}' && depth > 0) {
                depth--
                val objectStart = objectStarts.removeAt(objectStarts.lastIndex)
                if (i - objectStart < 300_000) {
                    val fragment = source.substring(objectStart, i + 1)
                    try { candidates.add(JSONObject(fragment)) } catch (_: Exception) { }
                }
            }
        }
        // Also accept a top-level JSON array of profile objects.
        try {
            val trimmed = source.trim()
            if (trimmed.startsWith("[")) {
                val arr = JSONArray(trimmed)
                for (i in 0 until arr.length()) if (arr.opt(i) is JSONObject) candidates.add(arr.getJSONObject(i))
            } else if (trimmed.startsWith("{")) candidates.add(JSONObject(trimmed))
        } catch (_: Exception) { }

        val expanded = mutableListOf<JSONObject>()
        candidates.forEach { collectNestedObjects(it, expanded) }
        for (obj in expanded) {
            val keys = obj.keys().asSequence().map { it.lowercase() }.toSet()
            val matched = keys.count { it in profileKeys }
            val looksLikeProfile = matched >= 3 && (
                keys.any { it in setOf("name", "tunneltype", "v2rayconfig", "v2rayaddress", "proxyport", "payload") }
            )
            if (!looksLikeProfile) continue
            val name = obj.optString("Name", obj.optString("name", "Profile ${profiles.size + 1}"))
            val stable = name + "|" + obj.optString("TunnelType") + "|" + obj.optString("V2rayAddress") + "|" + obj.optString("V2rayPort")
            if (!profiles.containsKey(stable)) profiles[stable] = obj
        }

        if (profiles.isEmpty()) {
            out.append("No complete structured server-profile records were found in readable APK/text data.\n")
            out.append("This does not prove the app has no servers: profiles may be downloaded at runtime, encrypted, or assembled in compiled code.\n")
            return
        }
        out.append("Found ${profiles.size} structured profile record(s). Values below are taken from matching records; missing fields are not guessed.\n")
        profiles.values.forEachIndexed { index, obj ->
            val safe = JSONObject()
            val it = obj.keys()
            while (it.hasNext()) {
                val key = it.next()
                val value = obj.opt(key)
                val sensitive = isSensitive(key) || key.equals("V2rayConfig", true) || key.equals("DefaultOVPNCert", true)
                safe.put(key, if (sensitive && value !is Boolean && value != JSONObject.NULL && value.toString().isNotBlank()) "[REDACTED]" else value)
            }
            out.append("\nPROFILE ${index + 1}\n")
            out.append(safe.toString(2)).append('\n')
        }
    }

    private fun collectNestedObjects(value: Any?, output: MutableList<JSONObject>) {
        when (value) {
            is JSONObject -> {
                output.add(value)
                val keys = value.keys()
                while (keys.hasNext()) collectNestedObjects(value.opt(keys.next()), output)
            }
            is JSONArray -> for (i in 0 until value.length()) collectNestedObjects(value.opt(i), output)
        }
    }

    private fun appendDetections(out: StringBuilder, source: String) {
        val protocols = listOf("OpenVPN", "SSH", "DNSTT", "Hysteria", "VLESS", "XHTTP", "WebSocket", "SlowDNS", "UDP")
        val found = protocols.filter { source.contains(it, true) }
        out.append("Protocols / indicators: ${if (found.isEmpty()) "No known protocol labels found" else found.joinToString(", ")}\n")
        val hosts = Regex("(?i)(?<![A-Z0-9_-])(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\\.)+[A-Z]{2,}(?![A-Z0-9_-])")
            .findAll(source).map { it.value.lowercase() }.distinct().take(80).toList()
        out.append("Hostnames found (${hosts.size} shown):\n")
        hosts.forEach { out.append(" • $it\n") }
        val ips = Regex("(?<![0-9])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9])")
            .findAll(source).map { it.value }.distinct().take(80).toList()
        out.append("IPv4 strings found (${ips.size} shown):\n")
        ips.forEach { out.append(" • $it\n") }
        val ports = Regex("(?i)(?:port|listen|remote)[\\\"'\\s:=]+([0-9]{1,5})").findAll(source)
            .mapNotNull { it.groupValues.getOrNull(1)?.toIntOrNull() }.filter { it in 1..65535 }.distinct().take(60).toList()
        out.append("Port values found: ${if (ports.isEmpty()) "None identified" else ports.joinToString(", ")}\n")
        val sensitiveKeys = listOf("password", "passwd", "token", "secret", "uuid", "privatekey", "h2pass", "slowdnskey", "certificate", "cert")
        val foundKeys = sensitiveKeys.filter { source.contains(it, true) }
        if (foundKeys.isNotEmpty()) out.append("Sensitive field labels detected (values hidden): ${foundKeys.joinToString(", ")}\n")
    }

    private fun isSensitive(key: String) = listOf("pass", "password", "token", "secret", "uuid", "key", "cert", "auth", "user").any { key.contains(it, true) }

    private fun displayName(uri: Uri): String =
        contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) ?: "selected-file" else "selected-file"
        } ?: "selected-file"

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()
    private fun matchWrap() = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(9) }
}
