package com.juan.apkdecode

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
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
    private var latestAnalysisResult: AnalysisResult? = null
    private val scanCancelled = AtomicBoolean(false)
    private var scanRunning = false

    private val requestOpen = 4101
    private val requestSave = 4102
    private val requestVpnPrepare = 4103
    private val requestOpenForBrowse = 4104
    private var pendingCapturePackage: String? = null
    private var captureDialog: AlertDialog? = null
    private var capturePollHandler: Handler? = null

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
            text = "VPN • SERVER • TWEAKS • AUTO-DECODE BOT | v${BuildConfig.VERSION_NAME}"
            textSize = 13f; setTextColor(Color.rgb(32, 200, 120)); setPadding(0, dp(5), 0, dp(16))
        })

        root.addView(actionButton("DEEP SCAN & DECODE APK", "APK"))
        root.addView(actionButton("SCAN INSTALLED APP", "INSTALLED"))
        root.addView(Button(this).apply {
            text = "NETWORK / SERVER LIST"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(190, 35, 130))
            setOnClickListener { showRecoveredNetworkList() }
        }, matchWrap())
        root.addView(Button(this).apply {
            text = "RECOVERED TWEAKS"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(135, 65, 170))
            setOnClickListener { showRecoveredTweaks() }
        }, matchWrap())
        root.addView(Button(this).apply {
            text = "NETWORK INDICATORS"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(45, 105, 155))
            setOnClickListener { showNetworkIndicators() }
        }, matchWrap())
        root.addView(Button(this).apply {
            text = "SERVER EXTRACTION"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(20, 130, 90))
            setOnClickListener { showServerExtraction() }
        }, matchWrap())
        root.addView(Button(this).apply {
            text = "NETWORK ANALYSIS"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(25, 90, 140))
            setOnClickListener { showNetworkAnalysis() }
        }, matchWrap())
        root.addView(Button(this).apply {
            text = "AUTOMATIC DECODE / CONFIG EVIDENCE"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(95, 105, 45))
            setOnClickListener { showDecodeEvidence() }
        }, matchWrap())
        root.addView(Button(this).apply {
            text = "APK STRUCTURE / DEX / NATIVE"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(65, 80, 115))
            setOnClickListener { showApkStructure() }
        }, matchWrap())
        root.addView(actionButton("IMPORT UPDATE RESPONSE / CONFIG", "TEXT"))

        root.addView(Button(this).apply {
            text = "BROWSE ARCHIVE (MT MANAGER STYLE)"
            setTextColor(Color.BLACK); setBackgroundColor(Color.rgb(90, 180, 230))
            setOnClickListener {
                if (scanRunning) { Toast.makeText(this@MainActivity, "A scan is already running", Toast.LENGTH_SHORT).show(); return@setOnClickListener }
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                }
                startActivityForResult(intent, requestOpenForBrowse)
            }
        }, matchWrap())
        root.addView(Button(this).apply {
            text = "BROWSE INSTALLED APP (MT MANAGER STYLE)"
            setTextColor(Color.BLACK); setBackgroundColor(Color.rgb(90, 180, 230))
            setOnClickListener {
                if (scanRunning) { Toast.makeText(this@MainActivity, "A scan is already running", Toast.LENGTH_SHORT).show(); return@setOnClickListener }
                showInstalledApps(forBrowsing = true)
            }
        }, matchWrap())

        root.addView(Button(this).apply {
            text = "CAPTURE LIVE CONNECTIONS (EXPERIMENTAL)"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(120, 70, 20))
            setOnClickListener {
                if (scanRunning) { Toast.makeText(this@MainActivity, "A scan is already running", Toast.LENGTH_SHORT).show(); return@setOnClickListener }
                showCaptureAppPicker()
            }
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
            if (type == "INSTALLED") { showInstalledApps(); return@setOnClickListener }
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                this.type = if (type == "APK") "*/*" else "*/*"
                if (type != "APK") putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("text/plain", "application/json", "application/*+json"))
            }
            startActivityForResult(intent, requestOpen)
        }
        layoutParams = matchWrap()
    }

    @Deprecated("Legacy document picker callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == requestVpnPrepare) {
            val pkg = pendingCapturePackage
            pendingCapturePackage = null
            if (resultCode == RESULT_OK && pkg != null) {
                launchCaptureDialog(pkg)
            } else {
                Toast.makeText(this, "VPN permission was not granted — capture needs it to run.", Toast.LENGTH_LONG).show()
            }
            return
        }
        if (resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        when (requestCode) {
            requestOpen -> dispatch(uri)
            requestOpenForBrowse -> openArchiveBrowserForUri(uri)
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
        if (listOf(".apk", ".apks", ".xapk", ".zip").any { name.endsWith(it, true) }) runApkScan(uri, name) else runConfigScan(uri, name)
    }

    /** Copies the picked file into the cache (same pattern Analyzer uses) and opens it in the
     *  archive browser. Any file type is accepted - the browser itself discovers whether the
     *  bytes are actually a valid zip/apk when it tries to open them. */
    private fun openArchiveBrowserForUri(uri: Uri) {
        val name = displayName(uri)
        Thread {
            try {
                val temp = java.io.File(cacheDir, "browse-${System.currentTimeMillis()}-${name.replace('/', '_')}")
                contentResolver.openInputStream(uri)?.use { input ->
                    temp.outputStream().use { input.copyTo(it) }
                } ?: throw IllegalStateException("Cannot open the selected file")
                runOnUiThread { ArchiveBrowserActivity.start(this, temp.absolutePath, name) }
            } catch (t: Throwable) {
                runOnUiThread { Toast.makeText(this, "Could not open: ${t.message}", Toast.LENGTH_LONG).show() }
            }
        }.start()
    }

    // ---------------------------------------------------------------- APK scan ----

    private fun runApkScan(uri: Uri, name: String) {
        startApkScan(name) { listener -> Analyzer.analyze(this, uri, name, listener) }
    }

    private fun runInstalledApkScan(apkPath: String, name: String) {
        val file = java.io.File(apkPath)
        startApkScan(name) { listener -> Analyzer.analyzeInstalledFile(this, file, name, listener) }
    }

    private fun showInstalledApps(forBrowsing: Boolean = false) {
        try {
            val pm = packageManager
            val apps = pm.getInstalledApplications(0)
                .filter { it.packageName != packageName && it.sourceDir.isNotBlank() }
                .sortedBy { pm.getApplicationLabel(it).toString().lowercase() }
            if (apps.isEmpty()) {
                Toast.makeText(this, "No installed applications were found.", Toast.LENGTH_LONG).show()
                return
            }
            val labels = apps.map { "${pm.getApplicationLabel(it)}  (${it.packageName})" }.toTypedArray()
            AlertDialog.Builder(this)
                .setTitle(if (forBrowsing) "Select installed app to browse" else "Select installed app to scan")
                .setItems(labels) { _, which ->
                    val selected = apps[which]
                    val label = pm.getApplicationLabel(selected).toString()
                    if (forBrowsing) {
                        // sourceDir is base.apk only; splitSourceDirs (if any) hold the other
                        // installed splits, which is exactly where a native library can live
                        // when base.apk itself has no lib/ directory. Both are made browsable.
                        val allDirs = (listOf(selected.sourceDir) + (selected.splitSourceDirs?.toList() ?: emptyList()))
                            .filter { it.isNotBlank() }
                        if (allDirs.size == 1) {
                            ArchiveBrowserActivity.start(this, allDirs[0], "$label.apk")
                        } else {
                            val splitLabels = allDirs.mapIndexed { i, path ->
                                if (i == 0) "base.apk" else java.io.File(path).name
                            }.toTypedArray()
                            AlertDialog.Builder(this)
                                .setTitle("$label has ${allDirs.size} installed packages — pick one")
                                .setItems(splitLabels) { _, splitWhich ->
                                    ArchiveBrowserActivity.start(this, allDirs[splitWhich], splitLabels[splitWhich])
                                }
                                .setNegativeButton("CANCEL", null)
                                .show()
                        }
                    } else {
                        val allDirs = (listOf(selected.sourceDir) + (selected.splitSourceDirs?.toList() ?: emptyList()))
                            .filter { it.isNotBlank() }
                        if (allDirs.size == 1) {
                            runInstalledApkScan(allDirs[0], "$label.apk")
                        } else {
                            val splitLabels = allDirs.mapIndexed { i, path ->
                                if (i == 0) "base.apk" else java.io.File(path).name
                            }.toTypedArray()
                            AlertDialog.Builder(this)
                                .setTitle("$label has ${allDirs.size} APK parts — select one to scan")
                                .setMessage("Scan each split separately to inspect all installed components. The base APK alone may not contain every native library or resource.")
                                .setItems(splitLabels) { _, splitWhich ->
                                    runInstalledApkScan(allDirs[splitWhich], "$label — ${splitLabels[splitWhich]}")
                                }
                                .setNegativeButton("CANCEL", null)
                                .show()
                        }
                    }
                }
                .setNegativeButton("CANCEL", null)
                .show()
        } catch (t: Throwable) {
            Toast.makeText(this, "Could not list installed apps: ${t.message}", Toast.LENGTH_LONG).show()
        }
    }

    // ---------------------------------------------------------------- live capture (experimental) ----

    private fun showCaptureAppPicker() {
        try {
            val pm = packageManager
            val apps = pm.getInstalledApplications(0)
                .filter { it.packageName != packageName && it.sourceDir.isNotBlank() }
                .sortedBy { pm.getApplicationLabel(it).toString().lowercase() }
            if (apps.isEmpty()) {
                Toast.makeText(this, "No installed applications were found.", Toast.LENGTH_LONG).show()
                return
            }
            // Deliberately no .setMessage() here: combining a message with .setItems() on the
            // same AlertDialog is unreliable across Android versions - one or the other can
            // silently fail to render (observed: the list vanished, only the message showed).
            // The explanation goes in a Toast first instead, then a plain list dialog.
            Toast.makeText(
                this,
                "Only the app you pick is touched. While capture runs, ITS connections will not " +
                    "actually succeed — this watches the handshake, it does not let the connection " +
                    "through. Stop capture to restore it.",
                Toast.LENGTH_LONG
            ).show()
            val labels = apps.map { "${pm.getApplicationLabel(it)}  (${it.packageName})" }.toTypedArray()
            AlertDialog.Builder(this)
                .setTitle("Capture which app's connections?")
                .setItems(labels) { _, which -> startCaptureFlow(apps[which].packageName) }
                .setNegativeButton("CANCEL", null)
                .show()
        } catch (t: Throwable) {
            Toast.makeText(this, "Could not list installed apps: ${t.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun startCaptureFlow(pkg: String) {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            pendingCapturePackage = pkg
            startActivityForResult(prepareIntent, requestVpnPrepare)
        } else {
            launchCaptureDialog(pkg)
        }
    }

    private fun launchCaptureDialog(pkg: String) {
        val intent = Intent(this, CaptureVpnService::class.java).apply {
            putExtra(CaptureVpnService.EXTRA_TARGET_PACKAGE, pkg)
        }
        startService(intent)

        val view = TextView(this).apply {
            text = "Starting capture for $pkg …\nOpen that app now and try to connect."
            setTextIsSelectable(true); setPadding(dp(16), dp(16), dp(16), dp(16))
            setTextColor(Color.rgb(225, 232, 227))
        }
        val scroll = ScrollView(this).apply { addView(view) }

        val dialog = AlertDialog.Builder(this)
            .setTitle("Live capture — $pkg")
            .setView(scroll)
            .setPositiveButton("STOP & SHOW REPORT", null) // listener attached below to avoid auto-dismiss
            .setNeutralButton("VIEW DIAGNOSTIC LOG") { _, _ -> showDiagnosticLog() }
            .setCancelable(false)
            .create()
        captureDialog = dialog
        dialog.show()
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            stopCaptureAndShowReport(pkg)
            dialog.dismiss()
        }

        val handler = Handler(Looper.getMainLooper())
        capturePollHandler = handler
        val poll = object : Runnable {
            override fun run() {
                val events = synchronized(CaptureVpnService.events) { CaptureVpnService.events.toList() }
                view.text = if (events.isEmpty()) {
                    "Capturing for $pkg — no connections observed yet.\nOpen that app and try to connect."
                } else {
                    buildString {
                        append("Capturing for $pkg — ${events.size} connection attempt(s) observed:\n\n")
                        events.takeLast(200).forEach { append("• ").append(it.describe()).append('\n') }
                    }
                }
                if (CaptureVpnService.running.get()) handler.postDelayed(this, 1000)
            }
        }
        handler.post(poll)
    }

    private fun stopCaptureAndShowReport(pkg: String) {
        capturePollHandler = null
        startService(Intent(this, CaptureVpnService::class.java).setAction(CaptureVpnService.ACTION_STOP))
        val events = synchronized(CaptureVpnService.events) { CaptureVpnService.events.toList() }

        val sb = StringBuilder()
        sb.append("LIVE CAPTURE (EXPERIMENTAL) — $pkg\n")
        sb.append("--------------------------------------------------------------\n")
        sb.append("This is runtime network data observed while the app ran, NOT recovered from the APK file.\n")
        sb.append("While capture ran, this app's own connections did not actually succeed — only the\n")
        sb.append("destination and, where TLS was used, the real server hostname were captured.\n\n")
        if (events.isEmpty()) {
            sb.append("No connection attempts were observed. Either the app made no network attempt while\n" +
                "capture was running, or nothing reached this device's network stack — try again and make\n" +
                "sure to actually use the app (open it, tap connect) while the dialog is showing.\n")
        } else {
            val distinctDestinations = events.map { "${it.destIp}:${it.destPort}" }.distinct()
            sb.append("DISTINCT DESTINATIONS (${distinctDestinations.size}):\n")
            events.forEach { sb.append(" • ").append(it.describe()).append('\n') }
        }

        val merged = JSONObject(lastExportJson?.toString() ?: "{}")
        val liveArray = org.json.JSONArray()
        events.forEach { liveArray.put(it.toJson()) }
        val meta = merged.optJSONObject("_JuanApkDecodeMeta") ?: JSONObject()
        meta.put("liveCaptureTargetPackage", pkg)
        meta.put("liveCaptureEvents", liveArray)
        meta.put("liveCaptureNote", "Runtime-observed network destinations, not statically recovered from the APK. Connections were watched, not actually allowed through.")
        merged.put("_JuanApkDecodeMeta", meta)
        lastExportJson = merged

        latestReportText = sb.toString() + "\n\n" + latestReportText
        output.text = latestReportText
        Toast.makeText(this, "Capture stopped — normal connectivity restored for $pkg.", Toast.LENGTH_LONG).show()
    }

    private fun showDiagnosticLog() {
        val file = CaptureVpnService.diagnosticLogFile(this)
        val text = if (file.exists()) file.readText().takeLast(20_000) else "(no diagnostic log yet)"
        AlertDialog.Builder(this)
            .setTitle("Capture diagnostic log")
            .setMessage(if (text.isBlank()) "(empty)" else text)
            .setPositiveButton("OK", null)
            .show()
    }

    private fun startApkScan(name: String, analyze: (ScanListener) -> AnalysisResult) {
        scanCancelled.set(false)
        scanRunning = true
        setScanningUi(true)
        output.text = "Starting analysis of $name …"
        val includeSensitive = includeSensitiveCheck.isChecked
        Thread {
            val listener = object : ScanListener {
                override fun onProgress(p: ScanProgress) {
                    runOnUiThread {
                        progressBar.progress = p.percent
                        progressLabel.text = "${p.engine} — ${p.currentFile.ifBlank { "…" }}\\n" +
                            "${p.processed}/${p.total} entries (${p.percent}%)  •  confirmed ${p.confirmed}  •  partial ${p.partial}  •  failed ${p.failed}"
                    }
                }
                override fun isCancelled(): Boolean = scanCancelled.get()
            }
            try {
                val result = analyze(listener)
                latestAnalysisResult = result
                val exportJson = JsonExporter.build(result, includeSensitive)
                val report = ReportFormatter.format(result)
                offerAutomaticOnlineUpdate(result, exportJson, report, includeSensitive)
            } catch (t: Throwable) {
                CrashLog.write(this, t)
                showResult(null, crashMessage(t))
            }
        }.start()
    }

    /** Offer one-tap retrieval for discovered public HTTPS config documents; no URL typing is required. */
    private fun offerAutomaticOnlineUpdate(
        result: AnalysisResult,
        exportJson: JSONObject,
        report: String,
        includeSensitive: Boolean
    ) {
        val urls = OnlineConfigEngine.eligibleReferences(result.remoteConfigRefs)
        runOnUiThread {
            if (urls.isEmpty()) {
                showResult(exportJson, report + "\n\nAUTOMATIC ONLINE UPDATE\n------------------------\n" +
                    "No eligible public HTTPS configuration document was identified. SDK-only references, ordinary endpoints, authenticated services and non-HTTPS URLs are not fetched automatically.\n")
                return@runOnUiThread
            }
            AlertDialog.Builder(this)
                .setTitle("Configuration sources discovered")
                .setMessage("Found ${urls.size} likely public HTTPS configuration URL(s).\n\nFetch these read-only public documents now? No credentials or authentication data will be sent.")
                .setNegativeButton("NOT NOW") { _, _ ->
                    showResult(exportJson, report + "\n\nONLINE UPDATE: Skipped by user.\n")
                }
                .setPositiveButton("FETCH CONFIG") { _, _ ->
                    progressBar.visibility = android.view.View.VISIBLE
                    progressLabel.text = "Fetching discovered public configuration documents…"
                    Thread {
                        val fetched = OnlineConfigEngine.fetchPublicDocuments(urls)
                        val combined = LinkedHashMap<String, RecoveredProfile>()
                        result.confirmed.forEach { p -> combined[profileKey(p)] = p }
                        result.partial.forEach { p -> if (!combined.containsKey(profileKey(p))) combined[profileKey(p)] = p }
                        fetched.flatMap { it.profiles }.forEach { p ->
                            val key = profileKey(p)
                            val old = combined[key]
                            if (old == null || (old.status == ProfileStatus.PARTIAL && p.status == ProfileStatus.CONFIRMED)) combined[key] = p
                        }
                        val confirmed = combined.values.filter { it.status == ProfileStatus.CONFIRMED }
                        val partial = combined.values.filter { it.status == ProfileStatus.PARTIAL }
                        val mergedJson = JSONObject(exportJson.toString())
                        val servers = org.json.JSONArray()
                        confirmed.forEach { p -> servers.put(if (includeSensitive) p.fields else ProfileClassifier.redacted(p.fields)) }
                        mergedJson.put("Servers", servers)
                        val meta = mergedJson.optJSONObject("_JuanApkDecodeMeta") ?: JSONObject()
                        meta.put("confirmedProfileCount", confirmed.size)
                        meta.put("partialProfileCount", partial.size)
                        meta.put("onlineDocumentsChecked", urls.size)
                        meta.put("onlineDocumentsRetrieved", fetched.count { it.status == "RETRIEVED" || it.status == "RETRIEVED_UNRECOGNIZED" })
                        meta.put("onlineFetchResults", org.json.JSONArray().apply {
                            fetched.forEach { f -> put(JSONObject().put("url", f.url).put("status", f.status).put("bytes", f.bytes).put("detail", f.detail)) }
                        })
                        mergedJson.put("_JuanApkDecodeMeta", meta)
                        val summary = buildString {
                            append("\n\nAUTOMATIC ONLINE CONFIGURATION UPDATE\n----------------------------------------\n")
                            fetched.forEach { f -> append("• ${f.status}: ${f.url} — ${f.detail}\n") }
                            append("\nTOTAL VERIFIED PROFILES: ${confirmed.size}\nPARTIAL PROFILES: ${partial.size}\n")
                            append("Only actual profile-shaped objects from returned documents are counted.\n")
                        }
                        runOnUiThread {
                            progressBar.visibility = android.view.View.GONE
                            progressLabel.text = "Online discovery complete — ${confirmed.size} confirmed profile(s)"
                            showResult(mergedJson, report + summary)
                        }
                    }.start()
                }
                .setOnCancelListener { showResult(exportJson, report + "\n\nONLINE UPDATE: Cancelled.\n") }
                .show()
        }
    }

    private fun profileKey(profile: RecoveredProfile): String {
        val f = profile.fields
        return listOf(f.optString("Name"), f.optString("ServerIPHost", f.optString("SlowDNSHost", f.optString("V2rayAddress", f.optString("V2rayHost", f.optString("ServerHost"))))), f.optString("ServerProtocol"))
            .joinToString("|")
    }

    /** Posts the finished scan result to the UI thread, itself defensively wrapped: a failure
     *  while formatting/displaying the result must not crash the whole app either. */

    /**
     * Searchable network catalogue backed only by profiles recovered by the APK engines.
     * "Confirmed" means schema-complete recovered data, not live reachability; "All recovered" includes partial profiles.
     * The UI never fabricates a country, server, rating, or working status.
     */
    private fun showRecoveredNetworkList() {
        val result = latestAnalysisResult
        if (result == null) {
            AlertDialog.Builder(this).setTitle("NETWORK / SERVER LIST")
                .setMessage("Scan an APK first. The list is populated from profiles actually recovered by the decoder.")
                .setPositiveButton("OK", null).show()
            return
        }
        val all = (result.confirmed + result.partial).distinctBy { p ->
            p.fields.optString("Name") + "|" +
                p.fields.optString("ServerIPHost", p.fields.optString("SlowDNSHost", p.fields.optString("V2rayAddress", p.fields.optString("V2rayHost", p.fields.optString("ServerHost"))))) + "|" +
                p.fields.optString("ServerPort")
        }
        val dialogRoot = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(8))
            setBackgroundColor(Color.rgb(232, 232, 232))
        }
        val search = EditText(this).apply {
            hint = "Search network name, host or protocol"
            isSingleLine = true
            setPadding(dp(12), dp(8), dp(12), dp(8))
            setBackgroundColor(Color.WHITE)
        }
        dialogRoot.addView(search, matchWrap())
        val tabs = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val listArea = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val listScroll = ScrollView(this).apply { addView(listArea) }
        var confirmedOnly = true
        fun render() {
            listArea.removeAllViews()
            val query = search.text.toString().trim().lowercase()
            val source = if (confirmedOnly) result.confirmed else all
            val matches = source.filter { p ->
                val f = p.fields
                val haystack = buildString {
                    f.keys().forEach { k -> append(k).append(' ').append(f.optString(k)).append(' ') }
                }.lowercase()
                query.isBlank() || haystack.contains(query)
            }
            if (matches.isEmpty()) {
                listArea.addView(TextView(this).apply {
                    text = if (source.isEmpty()) "No recovered profiles in this category." else "No matching network profiles."
                    setTextColor(Color.DKGRAY); setPadding(dp(14), dp(18), dp(14), dp(18))
                })
            }
            matches.take(500).forEach { profile ->
                val f = profile.fields
                val name = f.optString("Name").ifBlank { "Unnamed network" }
                val host = f.optString("ServerIPHost",
                    f.optString("SlowDNSHost", f.optString("V2rayAddress", "Host not recovered")))
                val protocol = f.optString("ServerProtocol",
                    f.optString("TunnelType", f.optString("V2rayProtocol", "Protocol not identified")))
                val row = Button(this).apply {
                    text = "🌐  $name\n     $host  •  $protocol"
                    textSize = 13f
                    gravity = android.view.Gravity.START or android.view.Gravity.CENTER_VERTICAL
                    setTextColor(Color.rgb(190, 35, 130))
                    setBackgroundColor(Color.WHITE)
                    setPadding(dp(12), dp(8), dp(12), dp(8))
                    setOnClickListener {
                        val details = buildString {
                            append("PROFILE STATUS: ").append(profile.status).append("\n\n")
                            f.keys().forEach { key ->
                                append(key).append(": ").append(f.opt(key)?.toString() ?: "").append('\n')
                            }
                            append("\nSource: ").append(profile.sourceHint)
                        }
                        AlertDialog.Builder(this@MainActivity).setTitle(name)
                            .setMessage(details).setPositiveButton("CLOSE", null).show()
                    }
                }
                val lp = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                lp.bottomMargin = dp(7)
                listArea.addView(row, lp)
            }
        }
        val recommended = Button(this).apply {
            text = "CONFIRMED"
            setOnClickListener { confirmedOnly = true; render() }
        }
        val allCountry = Button(this).apply {
            text = "ALL RECOVERED"
            setOnClickListener { confirmedOnly = false; render() }
        }
        tabs.addView(recommended, LinearLayout.LayoutParams(0, dp(44), 1f))
        tabs.addView(allCountry, LinearLayout.LayoutParams(0, dp(44), 1f))
        dialogRoot.addView(tabs)
        dialogRoot.addView(listScroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(460), 1f
        ))
        search.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) { render() }
            override fun afterTextChanged(s: android.text.Editable?) {}
        })
        render()
        AlertDialog.Builder(this).setTitle("RECOVERED NETWORKS (${result.confirmed.size} confirmed • ${result.partial.size} partial)")
            .setView(dialogRoot).setPositiveButton("CLOSE", null).show()
    }


    private fun showRecoveredTweaks() {
        val result = latestAnalysisResult
        if (result == null) {
            AlertDialog.Builder(this).setTitle("RECOVERED TWEAKS")
                .setMessage("Scan an APK first to look for payload, SNI, host-header and proxy tweak data.")
                .setPositiveButton("OK", null).show()
            return
        }
        val content = buildString {
            append("Recovered tweak records: ").append(result.tweaks.size).append("\n")
            append("COMPLETE means the extracted tweak fields are populated; it does not mean the tunnel works.\n\n")
            if (result.tweaks.isEmpty()) append("No structured tweak records were recovered from readable APK data.")
            result.tweaks.take(500).forEachIndexed { index, tweak ->
                val f = tweak.fields
                val name = f.optString("Name", f.optString("name", f.optString("Title", "Unnamed tweak")))
                append(index + 1).append(". ").append(name).append(" — ").append(tweak.status.name)
                tweak.protocolAssociation?.let { append(" — Protocol: ").append(it) }
                append('\n')
                f.keys().forEach { key -> append("   ").append(key).append(": ").append(f.opt(key)?.toString() ?: "").append('\n') }
                append("   Source: ").append(tweak.sourceHint).append("\n\n")
            }
            if (result.tweaks.size > 500) append("…more records are available in the JSON export.")
        }
        showScrollableDialog("RECOVERED TWEAKS (${result.tweaks.size})", content)
    }

    private fun showNetworkIndicators() {
        val result = latestAnalysisResult
        if (result == null) {
            AlertDialog.Builder(this).setTitle("NETWORK INDICATORS")
                .setMessage("Scan an APK first to collect network indicators.")
                .setPositiveButton("OK", null).show()
            return
        }
        val content = buildString {
            append("CANDIDATE HOSTS / DOMAINS (").append(result.candidateHosts.size).append(")\n")
            result.candidateHosts.forEach { append(" • ").append(it).append('\n') }
            append("\nCANDIDATE IP ADDRESSES (").append(result.candidateIps.size).append(")\n")
            result.candidateIps.forEach { append(" • ").append(it).append('\n') }
            append("\nPORTS (").append(result.candidatePorts.size).append(")\n")
            result.candidatePorts.forEach { append(" • ").append(it).append('\n') }
            append("\nPROTOCOL LABELS (").append(result.protocolLabels.size).append(")\n")
            result.protocolLabels.forEach { append(" • ").append(it).append('\n') }
            append("\nNATIVE TUNNEL ENGINES (").append(result.nativeTunnelEngines.size).append(")\n")
            result.nativeTunnelEngines.forEach { append(" • ").append(it).append('\n') }
            append("\nThese are static-analysis indicators. A candidate endpoint is not proof that the app connected to it.")
        }
        showScrollableDialog("NETWORK INDICATORS", content)
    }

    /**
     * SERVER EXTRACTION: every recovered server-profile object, confirmed or partial, each shown
     * with its classification, source file, and (for partial profiles) exactly which fields are
     * missing. This is the same underlying evidence as NETWORK / SERVER LIST, presented as a
     * flat extraction report rather than a searchable catalogue — the dedicated view section 4/13
     * of the project spec calls for.
     */
    private fun showServerExtraction() {
        val result = latestAnalysisResult
        if (result == null) {
            AlertDialog.Builder(this).setTitle("SERVER EXTRACTION")
                .setMessage("Scan an APK first. Results shown here come only from configuration actually recovered from the APK's own content.")
                .setPositiveButton("OK", null).show()
            return
        }
        val confirmed = result.confirmed
        val partial = result.partial
        val content = buildString {
            append("CONFIRMED (").append(confirmed.size).append(") — all required fields recovered, no placeholder values\n")
            append("--------------------------------------------------------------\n")
            if (confirmed.isEmpty()) append("None.\n")
            confirmed.take(300).forEachIndexed { index, p ->
                val f = p.fields
                val host = f.optString("ServerIPHost", f.optString("SlowDNSHost", f.optString("V2rayAddress", "")))
                val protocol = f.optString("ServerProtocol", f.optString("TunnelType", f.optString("V2rayProtocol", f.optString("V2rayProto", ""))))
                append(index + 1).append(". ").append(f.optString("Name", "(unnamed)")).append('\n')
                append("   Host: ").append(host.ifBlank { "(not present)" }).append("   Protocol: ").append(protocol.ifBlank { "(not present)" }).append('\n')
                append("   Source: ").append(p.sourceHint).append('\n')
            }
            if (confirmed.size > 300) append(" … ${confirmed.size - 300} more — see the JSON export\n")

            append("\nPARTIAL / INCOMPLETE (").append(partial.size).append(") — some fields recovered, essential fields missing\n")
            append("--------------------------------------------------------------\n")
            if (partial.isEmpty()) append("None.\n")
            partial.take(300).forEachIndexed { index, p ->
                val f = p.fields
                val host = f.optString("ServerIPHost", f.optString("SlowDNSHost", f.optString("V2rayAddress", "")))
                append(index + 1).append(". ").append(f.optString("Name", "(unnamed)")).append('\n')
                append("   Host: ").append(host.ifBlank { "(not present)" }).append('\n')
                append("   Missing: ").append(p.missingFields.joinToString(", ")).append('\n')
                p.reason?.let { append("   Reason: ").append(it).append('\n') }
                append("   Source: ").append(p.sourceHint).append('\n')
            }
            if (partial.size > 300) append(" … ${partial.size - 300} more — see the JSON export\n")

            if (result.configurationEvidence.isNotEmpty()) {
                append("\nCONFIGURATION ASSET EVIDENCE (").append(result.configurationEvidence.size).append(") — template/opaque files, not profiles\n")
                append("--------------------------------------------------------------\n")
                result.configurationEvidence.take(100).forEach { finding ->
                    append(" • ").append(finding.entryName).append(" — ").append(finding.kind).append('\n')
                    append("   ").append(finding.detail).append('\n')
                }
            }
            append("\nA CONFIRMED label means the required fields were present and non-placeholder in the APK's own data — it is not proof the server is currently reachable.\n")
        }
        showScrollableDialog("SERVER EXTRACTION (${confirmed.size} confirmed • ${partial.size} partial)", content)
    }

    /**
     * NETWORK ANALYSIS: the same unconfirmed host/IP indicators as NETWORK INDICATORS, but split
     * by [NetworkClassifier] into likely VPN candidates versus addresses that are almost
     * certainly something else (a public DNS resolver, an SDK/cloud/CDN endpoint, or a private
     * reserved IP range) — so a long list of indicators isn't read as 150 possible VPN servers
     * when most of it is ordinary library/SDK noise.
     */
    /** Shows the exact asset-level evidence produced by the automatic decode/config inspector. */
    private fun showDecodeEvidence() {
        val result = latestAnalysisResult
        if (result == null) {
            AlertDialog.Builder(this).setTitle("AUTOMATIC DECODE / CONFIG EVIDENCE")
                .setMessage("Scan an APK first. This view reports recognized templates, opaque assets and supported decoding stages.")
                .setPositiveButton("OK", null).show()
            return
        }
        val findings = result.configurationEvidence
        val stages = result.decodeStages
        if (findings.isEmpty() && stages.isEmpty()) {
            AlertDialog.Builder(this).setTitle("AUTOMATIC DECODE")
                .setMessage("No supported decoding transformation produced configuration-like output, and no asset was classified as a known template or opaque configuration payload. This does not prove the APK contains no runtime or remotely supplied configuration. See the full analysis report for scan limits.")
                .setPositiveButton("CLOSE", null).show()
            return
        }
        val labels = findings.map { "ASSET: ${it.kind} — ${it.entryName} (${it.byteCount} bytes)" } +
            stages.map { "DECODE: depth ${it.depth} ${it.method} — ${it.sourceEntry} (${it.outputCharacters} chars)" }
        AlertDialog.Builder(this).setTitle("AUTO-DECODE / EVIDENCE (${labels.size})")
            .setItems(labels.toTypedArray()) { _, which ->
                val detail = if (which < findings.size) {
                    val item = findings[which]
                    "File: ${item.entryName}\nType: ${item.kind}\nSize: ${item.byteCount} bytes\n\n${item.detail}\n\nThis is evidence about an APK asset, not proof of a usable VPN profile or reachable server."
                } else {
                    val stage = stages[which - findings.size]
                    "Source: ${stage.sourceEntry}\nTransformation: ${stage.method}\nDepth: ${stage.depth}\nOutput type: ${stage.outputKind}\nOutput length: ${stage.outputCharacters} characters\n\nThe decoded candidate was passed to the server-profile, tweak and network classifiers. Raw decoded text is not duplicated here to avoid retaining credential material. Open Server Extraction or Recovered Tweaks to inspect values that were actually recovered."
                }
                AlertDialog.Builder(this).setTitle("EVIDENCE DETAILS").setMessage(detail)
                    .setPositiveButton("CLOSE", null).show()
            }.setPositiveButton("CLOSE", null).show()
    }

    /** Summarises bounded structural DEX and ELF/JNI findings without implying decompilation. */
    private fun showApkStructure() {
        val result = latestAnalysisResult
        if (result == null) {
            AlertDialog.Builder(this).setTitle("APK STRUCTURE")
                .setMessage("Scan an APK first to inspect DEX tables, methods, native libraries and JNI evidence.")
                .setPositiveButton("OK", null).show()
            return
        }
        val details = buildString {
            append("DEX FILES: ${result.dexAnalyses.size}\n")
            result.dexAnalyses.forEach { dex ->
                append("\n${dex.entryName} — DEX ${dex.dexVersion}\n")
                append("Strings: ${dex.stringCount} | Classes: ${dex.classCount} | Methods: ${dex.methodCount} | Native methods: ${dex.nativeMethodCount}\n")
                if (dex.protocolEvidence.isNotEmpty()) append("Protocol indicators: ${dex.protocolEvidence.joinToString(", ")}\n")
                append("Method-body evidence records: ${dex.codeEvidence.size}\n")
                dex.codeEvidence.take(40).forEach { code ->
                    append("  ${code.owner}->${code.methodName}\n")
                    if (code.featureLabels.isNotEmpty()) append("    Features: ${code.featureLabels.joinToString(", ")}\n")
                    if (code.stringReferences.isNotEmpty()) append("    Strings: ${code.stringReferences.joinToString(" | ")}\n")
                    if (code.methodCalls.isNotEmpty()) append("    Calls: ${code.methodCalls.take(20).joinToString(" | ")}\n")
                    if (code.fieldReferences.isNotEmpty()) append("    Fields: ${code.fieldReferences.take(20).joinToString(" | ")}\n")
                }
                dex.warnings.forEach { append("Warning: $it\n") }
            }
            append("\nNATIVE LIBRARIES: ${result.nativeLibraries.size}\n")
            result.nativeLibraries.forEach { lib ->
                append("\n${lib.entryName} (${lib.abi}, ${lib.elfClass}, ${lib.machine})\n")
                append("JNI_OnLoad: ${lib.jniOnLoad} | Exports: ${lib.jniExports.size}\n")
                if (lib.relevantExports.isNotEmpty()) append("Relevant exports: ${lib.relevantExports.joinToString(", ")}\n")
                if (lib.capabilities.isNotEmpty()) append("Capabilities: ${lib.capabilities.joinToString(", ")}\n")
            }
            append("\nJNI CORRELATIONS: ${result.jniCorrelations.size}\n")
            result.jniCorrelations.take(100).forEach { match ->
                append("${match.owner}->${match.method}${match.prototype} ⇢ ${match.libraryEntry} / ${match.exportedSymbol}\n")
            }
            append("\nLimit: this is structural/static evidence. It is not a full Java/DEX decompilation or native source recovery.")
        }
        val scroll = ScrollView(this)
        scroll.addView(TextView(this).apply {
            text = details; textSize = 13f; setTextColor(Color.WHITE)
            setTextIsSelectable(true); setPadding(dp(16), dp(16), dp(16), dp(16))
        })
        AlertDialog.Builder(this).setTitle("APK STRUCTURE / DEX / NATIVE")
            .setView(scroll).setPositiveButton("CLOSE", null).show()
    }

    private fun showNetworkAnalysis() {
        val result = latestAnalysisResult
        if (result == null) {
            AlertDialog.Builder(this).setTitle("NETWORK ANALYSIS")
                .setMessage("Scan an APK first to analyse its network indicators.")
                .setPositiveButton("OK", null).show()
            return
        }
        val classifiedHosts = NetworkClassifier.classifyHosts(result.candidateHosts)
        val classifiedIps = NetworkClassifier.classifyIps(result.candidateIps)
        val allClassified = classifiedHosts + classifiedIps
        val vpnCandidates = allClassified.filter { it.kind == NetworkIndicatorKind.VPN_CANDIDATE }
        val dnsResolvers = allClassified.filter { it.kind == NetworkIndicatorKind.DNS_RESOLVER }
        val sdkCloud = allClassified.filter { it.kind == NetworkIndicatorKind.SDK_OR_CLOUD_SERVICE }
        val privateReserved = allClassified.filter { it.kind == NetworkIndicatorKind.PRIVATE_OR_RESERVED }
        val placeholders = allClassified.filter { it.kind == NetworkIndicatorKind.PLACEHOLDER_OR_TEST }

        val content = buildString {
            append("VPN SERVER CANDIDATES (").append(vpnCandidates.size).append(") — not matched to a known DNS/SDK/cloud list; still unconfirmed\n")
            append("--------------------------------------------------------------\n")
            if (vpnCandidates.isEmpty()) append("None.\n")
            vpnCandidates.take(150).forEach { append(" • ").append(it.value).append('\n') }

            append("\nPUBLIC DNS RESOLVERS (").append(dnsResolvers.size).append(")\n")
            append("--------------------------------------------------------------\n")
            dnsResolvers.forEach { append(" • ").append(it.value).append(" — ").append(it.reason).append('\n') }

            append("\nSDK / CLOUD / CDN ENDPOINTS (").append(sdkCloud.size).append(")\n")
            append("--------------------------------------------------------------\n")
            sdkCloud.take(100).forEach { append(" • ").append(it.value).append(" — ").append(it.reason).append('\n') }

            if (privateReserved.isNotEmpty()) {
                append("\nPRIVATE / RESERVED ADDRESSES (").append(privateReserved.size).append(")\n")
                append("--------------------------------------------------------------\n")
                privateReserved.forEach { append(" • ").append(it.value).append(" — ").append(it.reason).append('\n') }
            }
            if (placeholders.isNotEmpty()) {
                append("\nPLACEHOLDER / TEST VALUES (").append(placeholders.size).append(")\n")
                append("--------------------------------------------------------------\n")
                placeholders.forEach { append(" • ").append(it.value).append(" — ").append(it.reason).append('\n') }
            }

            append("\nPORTS (").append(result.candidatePorts.size).append("): ")
            append(if (result.candidatePorts.isEmpty()) "none" else result.candidatePorts.joinToString(", ")).append('\n')
            append("PROTOCOL LABELS (").append(result.protocolLabels.size).append("): ")
            append(if (result.protocolLabels.isEmpty()) "none" else result.protocolLabels.joinToString(", ")).append('\n')

            if (result.remoteConfigRefs.isNotEmpty()) {
                append("\nREMOTE CONFIGURATION REFERENCES (").append(result.remoteConfigRefs.size).append(")\n")
                append("--------------------------------------------------------------\n")
                result.remoteConfigRefs.take(50).forEach { append(" • ").append(it.value).append(" — ").append(it.kind).append('\n') }
            }

            if (result.nativeTunnelEngines.isNotEmpty()) {
                append("\nNATIVE TUNNEL ENGINES (").append(result.nativeTunnelEngines.size).append(")\n")
                append("--------------------------------------------------------------\n")
                result.nativeTunnelEngines.forEach { append(" • ").append(it).append('\n') }
            }

            append("\nThese labels are heuristic (known-list matching), not verified connectivity. A VPN SERVER CANDIDATE is simply an address not matched to any known DNS/SDK/cloud list — it is not confirmed as a working server.\n")
        }
        showScrollableDialog("NETWORK ANALYSIS (${vpnCandidates.size} candidate • ${dnsResolvers.size} DNS • ${sdkCloud.size} SDK/cloud • ${placeholders.size} placeholder)", content)
    }

    private fun showScrollableDialog(title: String, content: String) {
        val textView = TextView(this).apply {
            text = content
            textSize = 13f
            setTextColor(Color.WHITE)
            setTextIsSelectable(true)
            setPadding(dp(16), dp(12), dp(16), dp(12))
        }
        val scroll = ScrollView(this).apply { addView(textView) }
        AlertDialog.Builder(this).setTitle(title).setView(scroll)
            .setPositiveButton("CLOSE", null).show()
    }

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
                val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: error("Cannot open selected file")
                // MMKV store files are binary (Tencent's memory-mapped key-value format, used
                // by apps like REG Tunnel VPN to cache their configuration/selected server). Text
                // decoding would corrupt them, so they're detected and parsed by MmkvEngine
                // before falling back to the ordinary text/JSON config path.
                if (MmkvEngine.looksLikeMmkvStoreFile(bytes)) {
                    analyzeMmkvFile(bytes, name, includeSensitive)
                } else {
                    val text = String(bytes, Charsets.UTF_8)
                    analyzeConfigText(text, name, includeSensitive)
                }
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

    private fun analyzeMmkvFile(bytes: ByteArray, name: String, includeSensitive: Boolean): String {
        val result = MmkvEngine.parse(bytes)
        val sb = StringBuilder()
        sb.append("MMKV STORE FILE — $name\n")
        sb.append("--------------------------------------------------------------\n")
        if (!result.recognized) {
            sb.append("NOT PARSED: ${result.note}\n")
            return sb.toString()
        }
        sb.append("Recognized MMKV store. ${result.entries.size} key/value record(s) read.\n")
        if (result.note != null) sb.append("Note: ${result.note}\n")
        sb.append("\n")

        // Any entry whose value is itself JSON (e.g. a cached "configData" blob) gets re-scanned
        // through the same profile/tweak classifiers used elsewhere, so a real cached Servers[]
        // or Networks[] record is reported the same way as everywhere else in this tool.
        val found = LinkedHashMap<String, RecoveredProfile>()
        val foundTweaks = LinkedHashMap<String, RecoveredTweak>()
        for (entry in result.entries) {
            sb.append("KEY: ${entry.key}\n")
            sb.append("  ${entry.display.take(2000)}\n\n")
            try {
                JsonFragmentFinder.findJsonObjects(entry.display).forEach { fragment ->
                    val parsed = if (fragment.trim().startsWith("[")) JSONArray(fragment) else JSONObject(fragment)
                    ProfileClassifier.walk(parsed, "mmkv:${entry.key}", found)
                }
            } catch (_: Throwable) { /* this value just isn't JSON - already shown above verbatim */ }
        }

        if (found.isNotEmpty()) {
            sb.append("--------------------------------------------------------------\n")
            sb.append("RECOVERED FROM CACHED MMKV DATA:\n")
            found.values.forEach { p ->
                val toShow = if (includeSensitive) p.fields else ProfileClassifier.redacted(p.fields)
                sb.append("[${p.status}] ${toShow.optString("Name", "(unnamed)")}: ${toShow}\n")
            }
        }
        return sb.toString()
    }

    private fun analyzeConfigText(text: String, name: String, includeSensitive: Boolean): String {
        val found = LinkedHashMap<String, RecoveredProfile>()
        val foundTweaks = LinkedHashMap<String, RecoveredTweak>()
        val rootWrapper = ProfileClassifier.findRootWrapper(text)
        JsonFragmentFinder.findJsonObjects(text).forEach { fragment ->
            try {
                val parsed = if (fragment.trim().startsWith("[")) JSONArray(fragment) else JSONObject(fragment)
                ProfileClassifier.walk(parsed, name, found)
                TweakClassifier.walk(parsed, name, foundTweaks)
            } catch (_: Exception) {}
        }
        rootWrapper?.optJSONArray("Servers")?.let { ProfileClassifier.walk(it, name, found) }
        ProfileUriEngine.parseText(text, name).forEach { p ->
            val key = p.fields.optString("URI", p.fields.optString("Name"))
            if (!found.containsKey(key)) found[key] = p
        }

        val confirmed = found.values.filter { it.status == ProfileStatus.CONFIRMED }
        val partial = found.values.filter { it.status == ProfileStatus.PARTIAL }

        val out = JSONObject()
        rootWrapper?.let { w -> for (k in ProfileSchema.ROOT_METADATA_FIELDS) if (w.has(k)) out.put(k, w.opt(k)) }
        val servers = JSONArray(); confirmed.forEach { servers.put(if (includeSensitive) it.fields else ProfileClassifier.redacted(it.fields)) }
        out.put("Servers", servers)
        val tweakArray = JSONArray()
        foundTweaks.values.forEach { t -> tweakArray.put(if (includeSensitive) t.fields else ProfileClassifier.redacted(t.fields)) }
        out.put("Tweaks", tweakArray)
        val meta = JSONObject()
        meta.put("tool", "JUAN APK DECODE"); meta.put("sourceFile", name)
        meta.put("confirmedProfileCount", confirmed.size); meta.put("partialProfileCount", partial.size)
        meta.put("recoveredTweakCount", foundTweaks.size)
        meta.put("sensitiveValuesIncluded", includeSensitive)
        out.put("_JuanApkDecodeMeta", meta)
        lastExportJson = out

        val sb = StringBuilder()
        sb.append("JUAN APK DECODE — CONFIGURATION FILE REPORT\n")
        sb.append("File: $name\nSize: ${text.length} characters\n\n")
        sb.append(if (rootWrapper != null) "Root configuration document recognised (matches reference schema wrapper).\n\n" else "")
        sb.append("CONFIRMED PROFILES (${confirmed.size}):\n")
        confirmed.take(300).forEach { p -> sb.append(" • ").append(p.fields.optString("Name", "(unnamed)")).append("  ")
            .append(p.fields.optString("ServerIPHost", p.fields.optString("SlowDNSHost", p.fields.optString("V2rayAddress", p.fields.optString("V2rayHost", p.fields.optString("ServerHost", "")))))).append('\n') }
        if (confirmed.size > 300) sb.append(" … ${confirmed.size - 300} more — see the JSON export\n")
        sb.append("\nRECOVERED TWEAKS (${foundTweaks.size}):\n")
        foundTweaks.values.take(300).forEach { t -> sb.append(" • ").append(t.fields.optString("Name", t.fields.optString("name", t.fields.optString("Title", "(unnamed tweak)")))).append(" — fields: ").append(t.fields.keys().asSequence().toList().joinToString(", ")).append('\n') }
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
