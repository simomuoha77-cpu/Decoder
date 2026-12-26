package com.juan.apkdecode

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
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
        CrashLog.install(this)
        window.statusBarColor = Color.rgb(8, 11, 9)
        window.navigationBarColor = Color.rgb(8, 11, 9)
        buildUi()
        CrashLog.readAndClear(this)?.let { crash ->
            val shown = "*** THE APP CRASHED LAST TIME IT RAN ***\n" +
                "Please copy this and share it so the cause can be fixed:\n\n$crash\n" +
                "----------------------------------------\n\n$latestReportText"
            latestReportText = shown
            output.text = shown
        }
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
        root.addView(Button(this).apply {
            text = "FETCH AUTHORIZED ONLINE CONFIG (HTTPS)"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(38, 48, 42))
            setOnClickListener { showOnlineFetchDialog() }
        }, matchWrap())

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

    private fun showOnlineFetchDialog() {
        val field = EditText(this).apply {
            hint = "https://your-authorized-service.example/config.json"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_URI
            setSingleLine(true)
        }
        val wrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), 0)
            addView(field, matchWrap())
            addView(TextView(this@MainActivity).apply {
                text = "Only fetch a configuration URL you own or are authorized to access. HTTPS only. This does not bypass login, subscription checks or encryption."
                textSize = 12f; setTextColor(Color.LTGRAY); setPadding(0, dp(8), 0, 0)
            })
        }
        AlertDialog.Builder(this)
            .setTitle("Online configuration update")
            .setView(wrap)
            .setNegativeButton("CANCEL", null)
            .setPositiveButton("FETCH") { _, _ -> runOnlineFetch(field.text.toString().trim()) }
            .show()
    }

    private fun runOnlineFetch(url: String) {
        if (url.isBlank()) { Toast.makeText(this, "Enter an authorized HTTPS URL", Toast.LENGTH_LONG).show(); return }
        val includeSensitive = includeSensitiveCheck.isChecked
        output.text = "Online configuration update started\nConnecting to the supplied HTTPS endpoint…"
        progressBar.visibility = android.view.View.VISIBLE
        progressBar.isIndeterminate = true
        Thread {
            val report = try {
                val content = OnlineConfigFetcher.fetchHttps(url)
                val result = analyzeConfigText(content, "online:${android.net.Uri.parse(url).host}", includeSensitive)
                "ONLINE CONFIGURATION UPDATE\nURL: ${android.net.Uri.parse(url).host}\nRetrieved bytes: ${content.toByteArray(Charsets.UTF_8).size}\n\n$result"
            } catch (t: Throwable) {
                "ONLINE CONFIGURATION UPDATE FAILED\n${t.javaClass.simpleName}: ${t.message ?: "No details"}\n\nIf the service requires authentication, a documented API and authorized credentials must be configured. No access controls were bypassed."
            }
            runOnUiThread {
                progressBar.isIndeterminate = false
                progressBar.visibility = android.view.View.GONE
                output.text = report
                latestReportText = report
            }
        }.start()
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
                showResult(exportJson, report)
            } catch (t: Throwable) {
                // Throwable, not Exception: an OutOfMemoryError or StackOverflowError from
                // scanning a large/adversarial APK must still produce a visible message instead
                // of silently killing the app.
                CrashLog.write(this, t)
                showResult(null, crashMessage(t))
            }
        }.start()
    }

    /** Posts the finished scan result to the UI thread, itself defensively wrapped: a failure
     *  while formatting/displaying the result must not crash the whole app either. */
    private fun showResult(exportJson: JSONObject?, report: String) {
        runOnUiThread {
            try {
                if (exportJson != null) lastExportJson = exportJson
                latestReportText = report
                output.text = report
                setScanningUi(false)
            } catch (t: Throwable) {
                CrashLog.write(this, t)
                val message = "Scan finished but the result could not be displayed.\n${crashMessage(t)}"
                try {
                    output.text = message
                    setScanningUi(false)
                } catch (_: Throwable) { /* at this point there is nothing more we can safely do */ }
            }
        }
    }

    private fun crashMessage(t: Throwable): String =
        "Analysis could not be completed.\n${t.javaClass.name}: ${t.message ?: "(no message)"}\n" +
            (t.stackTrace.take(8).joinToString("\n") { "  at $it" })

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
            } catch (t: Throwable) {
                CrashLog.write(this, t)
                crashMessage(t)
            }
            runOnUiThread {
                try {
                    output.text = report
                } catch (t: Throwable) {
                    CrashLog.write(this, t)
                }
            }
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
        confirmed.take(300).forEach { p -> sb.append(" • ").append(p.fields.optString("Name", "(unnamed)")).append("  ")
            .append(p.fields.optString("ServerIPHost", p.fields.optString("SlowDNSHost", ""))).append('\n') }
        if (confirmed.size > 300) sb.append(" … ${confirmed.size - 300} more — see the JSON export\n")
        sb.append("\nPARTIAL PROFILES (${partial.size}):\n")
        partial.take(300).forEach { p -> sb.append(" • ").append(p.fields.optString("Name", "(unnamed)"))
            .append(" — missing: ").append(p.missingFields.joinToString(", ")).append('\n') }
        if (partial.size > 300) sb.append(" … ${partial.size - 300} more — see the JSON export\n")
        if (confirmed.isEmpty() && partial.isEmpty()) {
            sb.append("No recognised server-profile objects found in this file.\n")
        }
        sb.append("\nUse EXPORT SERVER PROFILES to save the recovered JSON.\n")
        val text2 = sb.toString()
        return if (text2.length > 400_000) text2.substring(0, 400_000) + "\n…[truncated]" else text2
    }

    private fun displayName(uri: Uri): String =
        contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) ?: "selected-file" else "selected-file"
        } ?: "selected-file"

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()
    private fun matchWrap() = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(9) }
}
