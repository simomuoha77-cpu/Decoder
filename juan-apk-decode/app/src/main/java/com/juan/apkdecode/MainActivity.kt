package com.juan.apkdecode

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : Activity() {

    private lateinit var output: TextView
    private lateinit var progressBar: ProgressBar
    private lateinit var progressLabel: TextView
    private lateinit var cancelButton: Button
    private lateinit var includeSensitiveCheck: CheckBox
    private lateinit var exportButton: Button

    private var latestReportText: String = "JUAN APK DECODE\nChoose an APK, TXT or JSON file to begin."
    private var lastExportJson: JSONObject? = null
    private val scanCancelled = AtomicBoolean(false)
    private var scanRunning = false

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
        root.addView(TextView(this).apply {
            text = "JUAN APK DECODE"
            textSize = 25f; setTextColor(Color.WHITE); setTypeface(null, android.graphics.Typeface.BOLD)
        })
        root.addView(TextView(this).apply {
            text = "Static VPN server configuration extractor  •  APK / TXT / JSON"
            textSize = 13f; setTextColor(Color.rgb(32, 200, 120)); setPadding(0, dp(5), 0, dp(16))
        })

        root.addView(actionButton("OPEN APK FILE", "APK"))
        root.addView(actionButton("OPEN TXT / JSON CONFIG", "TEXT"))

        includeSensitiveCheck = CheckBox(this).apply {
            text = "Include real credential/key values in exported JSON (off = redacted)"
            setTextColor(Color.rgb(200, 210, 204)); textSize = 12f
            isChecked = false
            setPadding(0, dp(10), 0, 0)
        }
        root.addView(includeSensitiveCheck)

        exportButton = Button(this).apply {
            text = "EXPORT SERVER PROFILES (JSON)"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(38, 48, 42))
            setOnClickListener { exportCurrentResult() }
        }
        root.addView(exportButton, matchWrap())

        progressLabel = TextView(this).apply {
            text = ""; textSize = 12f; setTextColor(Color.rgb(32, 200, 120))
            setPadding(0, dp(14), 0, dp(4))
        }
        root.addView(progressLabel)
        progressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100; progress = 0; visibility = android.view.View.GONE
        }
        root.addView(progressBar, matchWrap())
        cancelButton = Button(this).apply {
            text = "CANCEL SCAN"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(90, 30, 30))
            visibility = android.view.View.GONE
            setOnClickListener { scanCancelled.set(true) }
        }
        root.addView(cancelButton, matchWrap())

        root.addView(TextView(this).apply {
            text = "ANALYSIS RESULTS"; textSize = 12f; setTextColor(Color.rgb(32, 200, 120))
            setPadding(0, dp(16), 0, dp(8))
        })
        val scroll = ScrollView(this)
        output = TextView(this).apply {
            text = latestReportText; textSize = 13f; setTextColor(Color.rgb(225, 232, 227))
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
            if (scanRunning) { Toast.makeText(this@MainActivity, "A scan is already running", Toast.LENGTH_SHORT).show(); return@setOnClickListener }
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
            requestOpen -> dispatch(uri)
            requestSave -> {
                val json = lastExportJson
                if (json == null) {
                    Toast.makeText(this, "Nothing to export yet — run a scan first.", Toast.LENGTH_LONG).show()
                } else {
                    contentResolver.openOutputStream(uri)?.bufferedWriter()?.use { it.write(json.toString(2)) }
                    Toast.makeText(this, "Export saved.", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun exportCurrentResult() {
        val json = lastExportJson
        if (json == null) {
            Toast.makeText(this, "Nothing to export yet — run a scan first.", Toast.LENGTH_LONG).show()
            return
        }
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/json"
            putExtra(Intent.EXTRA_TITLE, "juan-server-profiles.json")
        }
        startActivityForResult(intent, requestSave)
    }

    private fun dispatch(uri: Uri) {
        val name = displayName(uri)
        if (name.endsWith(".apk", true)) runApkScan(uri, name) else runConfigScan(uri, name)
    }

    // ---------------------------------------------------------------- APK scan ----

    private fun runApkScan(uri: Uri, name: String) {
        scanCancelled.set(false)
        scanRunning = true
        setScanningUi(true)
        output.text = "Starting analysis of $name …"
        val includeSensitive = includeSensitiveCheck.isChecked // read on the UI thread before the worker starts
        Thread {
            val listener = object : ScanListener {
                override fun onProgress(p: ScanProgress) {
                    runOnUiThread {
                        progressBar.progress = p.percent
                        progressLabel.text = "${p.engine} — ${p.currentFile.ifBlank { "…" }}\n" +
                            "${p.processed}/${p.total} entries (${p.percent}%)  •  confirmed ${p.confirmed}  •  partial ${p.partial}  •  failed ${p.failed}"
                    }
                }
                override fun isCancelled(): Boolean = scanCancelled.get()
            }
            try {
                val result = Analyzer.analyze(this, uri, name, listener)
                val exportJson = JsonExporter.build(result, includeSensitive)
                val report = ReportFormatter.format(result)
                runOnUiThread {
                    lastExportJson = exportJson
                    latestReportText = report
                    output.text = report
                    setScanningUi(false)
                }
            } catch (e: Exception) {
                val message = "Analysis could not be completed.\n${e.javaClass.simpleName}: ${e.message ?: "Unknown error"}"
                runOnUiThread {
                    latestReportText = message
                    output.text = message
                    setScanningUi(false)
                }
            }
        }.start()
    }

    private fun setScanningUi(running: Boolean) {
        scanRunning = running
        progressBar.visibility = if (running) android.view.View.VISIBLE else android.view.View.GONE
        cancelButton.visibility = if (running) android.view.View.VISIBLE else android.view.View.GONE
        if (!running) progressLabel.text = ""
    }

    // ---------------------------------------------------------------- TXT/JSON scan ----

    private fun runConfigScan(uri: Uri, name: String) {
        output.text = "Reading $name …"
        val includeSensitive = includeSensitiveCheck.isChecked // read on the UI thread before the worker starts
        Thread {
            val report = try {
                val text = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                    ?: error("Cannot open selected file")
                analyzeConfigText(text, name, includeSensitive)
            } catch (e: Exception) {
                "Analysis could not be completed.\n${e.javaClass.simpleName}: ${e.message ?: "Unknown error"}"
            }
            runOnUiThread { output.text = report }
        }.start()
    }

    private fun analyzeConfigText(text: String, name: String, includeSensitive: Boolean): String {
        val found = LinkedHashMap<String, RecoveredProfile>()
        val rootWrapper = ProfileClassifier.findRootWrapper(text)
        JsonFragmentFinder.findJsonObjects(text).forEach { fragment ->
            try {
                val parsed = if (fragment.trim().startsWith("[")) JSONArray(fragment) else JSONObject(fragment)
                ProfileClassifier.walk(parsed, name, found)
            } catch (_: Exception) {}
        }
        rootWrapper?.optJSONArray("Servers")?.let { ProfileClassifier.walk(it, name, found) }

        val confirmed = found.values.filter { it.status == ProfileStatus.CONFIRMED }
        val partial = found.values.filter { it.status == ProfileStatus.PARTIAL }

        val out = JSONObject()
        rootWrapper?.let { w -> for (k in ProfileSchema.ROOT_METADATA_FIELDS) if (w.has(k)) out.put(k, w.opt(k)) }
        val servers = JSONArray(); confirmed.forEach { servers.put(if (includeSensitive) it.fields else ProfileClassifier.redacted(it.fields)) }
        out.put("Servers", servers)
        val meta = JSONObject()
        meta.put("tool", "JUAN APK DECODE"); meta.put("sourceFile", name)
        meta.put("confirmedProfileCount", confirmed.size); meta.put("partialProfileCount", partial.size)
        meta.put("sensitiveValuesIncluded", includeSensitive)
        out.put("_JuanApkDecodeMeta", meta)
        lastExportJson = out

        val sb = StringBuilder()
        sb.append("JUAN APK DECODE — CONFIGURATION FILE REPORT\n")
        sb.append("File: $name\nSize: ${text.length} characters\n\n")
        sb.append(if (rootWrapper != null) "Root configuration document recognised (matches reference schema wrapper).\n\n" else "")
        sb.append("CONFIRMED PROFILES (${confirmed.size}):\n")
        confirmed.forEach { p -> sb.append(" • ").append(p.fields.optString("Name", "(unnamed)")).append("  ")
            .append(p.fields.optString("ServerIPHost", p.fields.optString("SlowDNSHost", ""))).append('\n') }
        sb.append("\nPARTIAL PROFILES (${partial.size}):\n")
        partial.forEach { p -> sb.append(" • ").append(p.fields.optString("Name", "(unnamed)"))
            .append(" — missing: ").append(p.missingFields.joinToString(", ")).append('\n') }
        if (confirmed.isEmpty() && partial.isEmpty()) {
            sb.append("No recognised server-profile objects found in this file.\n")
        }
        sb.append("\nUse EXPORT SERVER PROFILES to save the recovered JSON.\n")
        return sb.toString()
    }

    private fun displayName(uri: Uri): String =
        contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) ?: "selected-file" else "selected-file"
        } ?: "selected-file"

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()
    private fun matchWrap() = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(9) }
}
