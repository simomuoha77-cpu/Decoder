package com.juan.apkdecode

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * An MT Manager-style browser for one archive (APK/ZIP/JAR/AAR, or any split bundle whose
 * inner entries are themselves APKs). Lets the person walk the real directory tree - including
 * directories like lib/ that have no explicit zip entry of their own and so were previously
 * invisible to anything that only iterated declared entries - view a file's text/hex, extract
 * it to their own storage, or (for a nested archive entry) open it the same way, recursively.
 *
 * This never installs, runs, or modifies the archive it opens. It only reads.
 */
class ArchiveBrowserActivity : Activity() {

    companion object {
        private const val EXTRA_ARCHIVE_PATH = "archive_path"
        private const val EXTRA_DISPLAY_NAME = "display_name"
        private const val MAX_TEXT_VIEW_BYTES = 2 * 1024 * 1024
        private const val MAX_HEX_VIEW_BYTES = 64 * 1024
        // A nested archive entry (e.g. a split .apk inside an .apks/.xapk bundle) is copied into
        // the cache before it can be opened as its own archive. Capped so a crafted/zip-bomb-like
        // entry can't exhaust storage or memory just by being opened.
        private const val MAX_NESTED_ARCHIVE_COPY_BYTES = 200L * 1024 * 1024
        private const val requestExtract = 4201

        fun start(context: Context, archivePath: String, displayName: String) {
            val intent = Intent(context, ArchiveBrowserActivity::class.java)
                .putExtra(EXTRA_ARCHIVE_PATH, archivePath)
                .putExtra(EXTRA_DISPLAY_NAME, displayName)
            context.startActivity(intent)
        }
    }

    private lateinit var pathHeader: TextView
    private lateinit var statusLabel: TextView
    private lateinit var listView: ListView
    private var zipFile: ZipFile? = null
    private var allPaths: List<String> = emptyList()
    private var entryByPath: Map<String, ZipEntry> = emptyMap()
    private var currentDir: String = ""
    private var displayName: String = "archive"
    private var pendingExtractPath: String? = null
    private var pendingExtractSuggestedName: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val archivePath = intent.getStringExtra(EXTRA_ARCHIVE_PATH)
        displayName = intent.getStringExtra(EXTRA_DISPLAY_NAME) ?: "archive"
        buildUi()
        if (archivePath == null) {
            statusLabel.text = "No archive path was supplied."
            return
        }
        openArchive(archivePath)
    }

    override fun onDestroy() {
        super.onDestroy()
        try { zipFile?.close() } catch (_: Throwable) { /* best effort */ }
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        if (currentDir.isNotEmpty()) {
            // "lib/arm64-v8a" -> "lib"; "lib" (no '/' left) -> "" (back to the archive root).
            currentDir = currentDir.substringBeforeLast('/', "")
            renderDirectory()
        } else {
            super.onBackPressed()
        }
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(18), dp(16), dp(12))
            setBackgroundColor(Color.rgb(8, 11, 9))
        }
        root.addView(TextView(this).apply {
            text = "ARCHIVE BROWSER"
            textSize = 20f; setTextColor(Color.WHITE); setTypeface(null, Typeface.BOLD)
        })
        root.addView(TextView(this).apply {
            text = displayName
            textSize = 12f; setTextColor(Color.rgb(32, 200, 120)); setPadding(0, dp(3), 0, dp(10))
        })
        val navRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        navRow.addView(Button(this).apply {
            text = "UP"
            setTextColor(Color.WHITE); setBackgroundColor(Color.rgb(38, 48, 42))
            setOnClickListener { onBackPressed() }
        })
        pathHeader = TextView(this).apply {
            text = "/"
            textSize = 13f; setTextColor(Color.rgb(225, 232, 227))
            setPadding(dp(10), 0, 0, 0)
            gravity = android.view.Gravity.CENTER_VERTICAL
            setTextIsSelectable(true)
        }
        navRow.addView(pathHeader, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(navRow, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(8) })

        statusLabel = TextView(this).apply {
            text = "Opening archive…"
            textSize = 12f; setTextColor(Color.rgb(170, 180, 174))
            setPadding(0, 0, 0, dp(6))
        }
        root.addView(statusLabel)

        listView = ListView(this)
        root.addView(listView, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    private fun openArchive(path: String) {
        Thread {
            try {
                val zf = ZipFile(path)
                val paths = mutableListOf<String>()
                val entries = HashMap<String, ZipEntry>()
                val e = zf.entries()
                while (e.hasMoreElements()) {
                    val entry = e.nextElement()
                    if (entry.isDirectory) continue // directories are synthesized from file paths
                    val normalized = entry.name.removePrefix("/")
                    paths.add(normalized)
                    entries[normalized] = entry
                }
                runOnUi {
                    zipFile = zf
                    allPaths = paths
                    entryByPath = entries
                    statusLabel.text = "${paths.size} file(s). Tap a folder to open it, a file to view/extract it."
                    renderDirectory()
                }
            } catch (t: Throwable) {
                runOnUi {
                    statusLabel.text = "Could not open this as an archive: ${t.message}"
                }
            }
        }.start()
    }

    private fun runOnUi(block: () -> Unit) {
        if (!isFinishing) Handler(Looper.getMainLooper()).post { if (!isFinishing) block() }
    }

    private fun renderDirectory() {
        pathHeader.text = "/" + currentDir
        val children = ArchiveTree.childrenOf(
            allPaths, currentDir,
            sizeOf = { entryByPath[it]?.size ?: 0L },
            compressedSizeOf = { entryByPath[it]?.compressedSize ?: -1L }
        )
        val labels = children.map { node ->
            if (node.isDirectory) "\uD83D\uDCC1 ${node.name}/"
            else "\uD83D\uDCC4 ${node.name}   (${ArchiveTree.formatSize(node.sizeBytes)})"
        }
        listView.adapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, labels)
        listView.setOnItemClickListener { _, _, position, _ ->
            val node = children[position]
            if (node.isDirectory) {
                currentDir = node.fullPath.removeSuffix("/")
                renderDirectory()
            } else {
                showFileActions(node.fullPath, node.name, node.sizeBytes)
            }
        }
    }

    private fun showFileActions(path: String, name: String, sizeBytes: Long) {
        val actions = mutableListOf("VIEW AS TEXT", "VIEW AS HEX", "EXTRACT TO DEVICE STORAGE")
        if (ArchiveTree.looksLikeArchiveByName(name)) actions.add("OPEN AS ARCHIVE")
        AlertDialog.Builder(this)
            .setTitle("$name  (${ArchiveTree.formatSize(sizeBytes)})")
            .setItems(actions.toTypedArray()) { _, which ->
                when (actions[which]) {
                    "VIEW AS TEXT" -> viewAsText(path)
                    "VIEW AS HEX" -> viewAsHex(path)
                    "EXTRACT TO DEVICE STORAGE" -> startExtract(path, name)
                    "OPEN AS ARCHIVE" -> openNestedArchive(path, name)
                }
            }
            .setNegativeButton("CANCEL", null)
            .show()
    }

    private fun readCapped(path: String, cap: Int): Pair<ByteArray, Boolean> {
        val zf = zipFile ?: return ByteArray(0) to false
        val entry = entryByPath[path] ?: return ByteArray(0) to false
        var bytes = ByteArray(0)
        var truncated = false
        zf.getInputStream(entry).use { input ->
            val buf = ByteArray(cap)
            var total = 0
            while (total < cap) {
                val n = input.read(buf, total, cap - total)
                if (n < 0) break
                total += n
            }
            truncated = total == cap && input.read() != -1
            bytes = buf.copyOf(total)
        }
        return bytes to truncated
    }

    private fun viewAsText(path: String) {
        Thread {
            try {
                val (bytes, truncated) = readCapped(path, MAX_TEXT_VIEW_BYTES)
                val text = String(bytes, Charsets.UTF_8)
                runOnUi { showTextDialog(path, text, truncated) }
            } catch (t: Throwable) {
                runOnUi { Toast.makeText(this, "Could not read this entry: ${t.message}", Toast.LENGTH_LONG).show() }
            }
        }.start()
    }

    private fun showTextDialog(path: String, text: String, truncated: Boolean) {
        val tv = TextView(this).apply {
            setText(if (truncated) "$text\n\n… (truncated; file is larger than the preview limit)" else text)
            textSize = 12f; setTextColor(Color.rgb(225, 232, 227))
            setPadding(dp(14), dp(14), dp(14), dp(14))
            setTextIsSelectable(true)
            typeface = Typeface.MONOSPACE
        }
        val scroll = ScrollView(this).apply { addView(tv) }
        AlertDialog.Builder(this).setTitle(path).setView(scroll).setPositiveButton("CLOSE", null).show()
    }

    private fun viewAsHex(path: String) {
        Thread {
            try {
                val (bytes, truncated) = readCapped(path, MAX_HEX_VIEW_BYTES)
                val dump = hexDump(bytes)
                runOnUi { showTextDialog(path, dump, truncated) }
            } catch (t: Throwable) {
                runOnUi { Toast.makeText(this, "Could not read this entry: ${t.message}", Toast.LENGTH_LONG).show() }
            }
        }.start()
    }

    private fun hexDump(bytes: ByteArray): String {
        val sb = StringBuilder()
        var offset = 0
        while (offset < bytes.size) {
            val lineLen = minOf(16, bytes.size - offset)
            sb.append(String.format("%08X  ", offset))
            for (i in 0 until 16) {
                if (i < lineLen) sb.append(String.format("%02X ", bytes[offset + i])) else sb.append("   ")
                if (i == 7) sb.append(' ')
            }
            sb.append(' ')
            for (i in 0 until lineLen) {
                val b = bytes[offset + i].toInt() and 0xFF
                sb.append(if (b in 0x20..0x7E) b.toChar() else '.')
            }
            sb.append('\n')
            offset += lineLen
        }
        return sb.toString()
    }

    private fun startExtract(path: String, name: String) {
        pendingExtractPath = path
        pendingExtractSuggestedName = sanitizeFileName(name)
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, pendingExtractSuggestedName)
        }
        startActivityForResult(intent, requestExtract)
    }

    private fun sanitizeFileName(name: String): String =
        name.substringAfterLast('/').ifBlank { "extracted.bin" }

    @Deprecated("Legacy document-picker callback, matches the rest of this project's activities")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != requestExtract || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        val path = pendingExtractPath ?: return
        pendingExtractPath = null
        Thread {
            try {
                val zf = zipFile
                val entry = entryByPath[path]
                if (zf == null || entry == null) {
                    runOnUi { Toast.makeText(this, "That entry is no longer available.", Toast.LENGTH_LONG).show() }
                    return@Thread
                }
                contentResolver.openOutputStream(uri)?.use { out ->
                    zf.getInputStream(entry).use { it.copyTo(out) }
                }
                runOnUi { Toast.makeText(this, "Extracted.", Toast.LENGTH_SHORT).show() }
            } catch (t: Throwable) {
                runOnUi { Toast.makeText(this, "Extraction failed: ${t.message}", Toast.LENGTH_LONG).show() }
            }
        }.start()
    }

    private fun openNestedArchive(path: String, name: String) {
        Thread {
            try {
                val zf = zipFile
                val entry = entryByPath[path]
                if (zf == null || entry == null) {
                    runOnUi { Toast.makeText(this, "That entry is no longer available.", Toast.LENGTH_LONG).show() }
                    return@Thread
                }
                val temp = File(cacheDir, "nested-${System.currentTimeMillis()}-${sanitizeFileName(name)}")
                var total = 0L
                var overCap = false
                zf.getInputStream(entry).use { input ->
                    temp.outputStream().use { output ->
                        val buf = ByteArray(64 * 1024)
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            total += n
                            if (total > MAX_NESTED_ARCHIVE_COPY_BYTES) { overCap = true; break }
                            output.write(buf, 0, n)
                        }
                    }
                }
                if (overCap) {
                    temp.delete()
                    runOnUi {
                        Toast.makeText(
                            this,
                            "This entry is larger than the ${ArchiveTree.formatSize(MAX_NESTED_ARCHIVE_COPY_BYTES)} " +
                                "safety limit for opening a nested archive here — extract it instead.",
                            Toast.LENGTH_LONG
                        ).show()
                    }
                    return@Thread
                }
                // Confirm it is actually a readable archive before handing it to a new browser
                // instance, so a misnamed file fails with a clear message instead of a crash.
                try { ZipFile(temp).close() } catch (t: Throwable) {
                    temp.delete()
                    runOnUi { Toast.makeText(this, "This file isn't a readable archive: ${t.message}", Toast.LENGTH_LONG).show() }
                    return@Thread
                }
                runOnUi { start(this, temp.absolutePath, name) }
            } catch (t: Throwable) {
                runOnUi { Toast.makeText(this, "Could not open as archive: ${t.message}", Toast.LENGTH_LONG).show() }
            }
        }.start()
    }
}
