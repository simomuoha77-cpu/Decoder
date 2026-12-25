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
                val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "text/plain"
                    putExtra(Intent.EXTRA_TITLE, "juan-apk-decode-report.txt")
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
        val out = StringBuilder("JUAN APK DECODE — APK INSPECTION REPORT\\nFile: $name\\n\\n")
        try {
            @Suppress("DEPRECATION")
            val info = packageManager.getPackageArchiveInfo(temp.absolutePath, PackageManager.GET_ACTIVITIES or PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES)
            if (info != null) {
                out.append("Package: ${info.packageName}\\nVersion: ${info.versionName ?: "Unknown"}\\n")
                val perms = info.requestedPermissions?.toList().orEmpty()
                out.append("Declared permissions (${perms.size}):\\n")
                perms.take(100).forEach { out.append(" • $it\\n") }
            } else out.append("Package metadata: Android could not parse the manifest metadata.\\n")
        } catch (e: Exception) { out.append("Package metadata unavailable: ${e.message}\\n") }
        val names = mutableListOf<String>()
        val strings = StringBuilder()
        temp.inputStream().use { raw -> ZipInputStream(raw).use { zip ->
            var entry = zip.nextEntry
            while (entry != null) {
                if (!entry.isDirectory) {
                    names.add(entry.name)
                    if (entry.name.startsWith("assets/") || entry.name.endsWith(".xml") || entry.name.endsWith(".json") || entry.name.endsWith(".txt") || entry.name.endsWith(".properties")) {
                        val bytes = zip.readBytes()
                        if (bytes.size <= 2_000_000) strings.append(String(bytes, Charsets.UTF_8)).append('\\n')
                    }
                }
                zip.closeEntry(); entry = zip.nextEntry
            }
        } }
        out.append("\\nAPK contents: ${names.size} entries\\n")
        listOf("AndroidManifest.xml", "classes.dex", "assets/", "lib/").forEach { token ->
            val count = names.count { if (token.endsWith("/")) it.startsWith(token) else it == token || it.startsWith("classes") && token == "classes.dex" }
            out.append(" • $token : $count\\n")
        }
        out.append("\\nEmbedded configuration indicators:\\n")
        appendDetections(out, strings.toString())
        out.append("\\nLIMITATIONS: This is static inspection. Binary resources, compiled code and encrypted configuration may not be fully decoded. No app code is executed.")
        temp.delete()
        return out.toString()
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
