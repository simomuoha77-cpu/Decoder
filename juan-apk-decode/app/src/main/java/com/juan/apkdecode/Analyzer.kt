package com.juan.apkdecode

import android.content.Context
import android.net.Uri
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream
import java.util.zip.ZipException
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

/** Live progress reported back to the UI while a scan runs. */
data class ScanProgress(
    val engine: String,
    val currentFile: String,
    val processed: Int,
    val total: Int,
    val confirmed: Int,
    val partial: Int,
    val failed: Int
) {
    val percent: Int get() = if (total <= 0) 0 else ((processed * 100L) / total).toInt().coerceIn(0, 100)
}

interface ScanListener {
    fun onProgress(p: ScanProgress)
    fun isCancelled(): Boolean
}

/** Everything recovered from one APK, ready for display and export. */
class AnalysisResult(
    val apkName: String,
    val apkSizeBytes: Long,
    val packageName: String?,
    val versionName: String?,
    val versionCode: Long?,
    val entryCount: Int,
    val dexCount: Int,
    val bytesScanned: Long,
    val entriesFailed: List<String>,
    val entriesSkippedOversize: Int,
    val wasCancelled: Boolean,
    val confirmed: List<RecoveredProfile>,
    val partial: List<RecoveredProfile>,
    val rootWrapper: JSONObject?,
    val remoteConfigRefs: List<RemoteConfigReference>,
    val dbResults: List<DbInspectionResult>,
    val candidateHosts: List<String>,
    val candidateIps: List<String>,
    val candidatePorts: List<Int>,
    val protocolLabels: List<String>,
    val unsupportedNotes: List<String>
)

/**
 * The analysis engines (A–H from the spec), run against one APK file. Each "engine" below is a
 * clearly separated pass; a failure in one does not stop the others. Nothing here installs or
 * executes the APK: entries are only read as bytes.
 */
object Analyzer {

    private const val MAX_ENTRY_BYTES_DEX = 48 * 1024 * 1024
    private const val MAX_ENTRY_BYTES_DEFAULT = 10 * 1024 * 1024
    private const val MAX_NESTED_ENTRIES = 500
    private const val MAX_COMPRESSION_RATIO = 300 // guards against a crafted entry claiming an
    // enormous uncompressed size for a tiny compressed one (a "zip-bomb" style entry).

    fun analyze(context: Context, uri: Uri, displayName: String, listener: ScanListener): AnalysisResult {
        val temp = File(context.cacheDir, "inspect-${System.currentTimeMillis()}.apk")
        context.contentResolver.openInputStream(uri)?.use { input ->
            temp.outputStream().use { input.copyTo(it) }
        } ?: error("Cannot open the selected APK")

        try {
            var packageName: String? = null
            var versionName: String? = null
            var versionCode: Long? = null
            try {
                val info = context.packageManager.getPackageArchiveInfo(temp.absolutePath, 0)
                packageName = info?.packageName
                versionName = info?.versionName
                versionCode = info?.let {
                    if (android.os.Build.VERSION.SDK_INT >= 28) it.longVersionCode else it.versionCode.toLong()
                }
            } catch (_: Exception) {
                // Manifest could not be parsed by the OS package parser (e.g. a non-standard or
                // heavily repackaged manifest). Package identity is simply left unknown.
            }

            val sourcesForProfileSearch = mutableListOf<Pair<String, String>>() // entryName -> text
            val entryNames = mutableListOf<String>()
            val failures = mutableListOf<String>()
            val dbResults = mutableListOf<DbInspectionResult>()
            var dexCount = 0
            var scannedBytes = 0L
            var skippedLarge = 0
            var cancelled = false

            ZipFile(temp).use { apk ->
                val allEntries = java.util.Collections.list(apk.entries()).filter { !it.isDirectory }
                val total = allEntries.size
                for ((index, entry) in allEntries.withIndex()) {
                    if (listener.isCancelled()) { cancelled = true; break }
                    entryNames.add(entry.name)
                    val isDex = entry.name.matches(Regex("classes(\\d*)\\.dex"))
                    listener.onProgress(
                        ScanProgress(
                            engine = when {
                                isDex -> "DEX analysis"
                                entry.name.startsWith("lib/") -> "Native library engine"
                                entry.name.startsWith("res/") || entry.name.startsWith("assets/") -> "Resource engine"
                                else -> "Archive engine"
                            },
                            currentFile = entry.name, processed = index, total = total,
                            confirmed = 0, partial = 0, failed = failures.size
                        )
                    )
                    try {
                        if (entry.size > 0 && entry.compressedSize > 0 &&
                            entry.size / entry.compressedSize > MAX_COMPRESSION_RATIO
                        ) {
                            failures.add("${entry.name}: rejected (extreme compression ratio, possible zip bomb)")
                            continue
                        }
                        val limit = if (isDex) MAX_ENTRY_BYTES_DEX else MAX_ENTRY_BYTES_DEFAULT
                        val bytes = apk.getInputStream(entry).use { readBounded(it, limit) }
                        if (bytes == null) { skippedLarge++; continue }
                        scannedBytes += bytes.size
                        if (isDex) {
                            dexCount++
                            val strings = DexEngine.extractStrings(bytes)
                            sourcesForProfileSearch.add(entry.name to strings.joinToString("\n"))
                        } else if (entry.name.endsWith(".zip", true) || entry.name.endsWith(".jar", true) || entry.name.endsWith(".apk", true)) {
                            val nested = scanNestedArchive(bytes, listener)
                            if (nested.isNotBlank()) sourcesForProfileSearch.add(entry.name to nested)
                        } else if (DbEngine.looksLikeSqlite(bytes)) {
                            val result = DbEngine.inspect(bytes, context.cacheDir, entry.name)
                            if (result != null) {
                                dbResults.add(result)
                                if (result.rows.isNotEmpty()) {
                                    val arr = JSONArray()
                                    result.rows.forEach { arr.put(it) }
                                    sourcesForProfileSearch.add(entry.name to arr.toString())
                                }
                            }
                        } else {
                            val textCandidates = StringBuilder()
                            val decoded = decodeCandidate(bytes)
                            if (decoded.isNotBlank()) textCandidates.append(decoded).append('\n')
                            val printable = PrintableStringEngine.extract(bytes)
                            if (printable.isNotBlank()) textCandidates.append(printable).append('\n')
                            val encodedFinds = EncodingEngine.findEncodedPayloads(printable)
                            if (encodedFinds.isNotBlank()) textCandidates.append(encodedFinds)
                            if (textCandidates.isNotBlank()) sourcesForProfileSearch.add(entry.name to textCandidates.toString())
                        }
                    } catch (e: ZipException) {
                        failures.add("${entry.name}: ${e.javaClass.simpleName} (unsupported or corrupt compression)")
                    } catch (e: Exception) {
                        failures.add("${entry.name}: ${e.javaClass.simpleName}")
                    }
                }
            }

            listener.onProgress(
                ScanProgress("Classifying results", "", entryNames.size, entryNames.size, 0, 0, failures.size)
            )

            val found = LinkedHashMap<String, RecoveredProfile>()
            var rootWrapper: JSONObject? = null
            val allTextJoined = StringBuilder()
            for ((entryName, text) in sourcesForProfileSearch) {
                allTextJoined.append(text).append('\n')
                if (rootWrapper == null) rootWrapper = ProfileClassifier.findRootWrapper(text)
                JsonFragmentFinder.findJsonObjects(text).forEach { fragment ->
                    try {
                        val parsed = if (fragment.trim().startsWith("[")) JSONArray(fragment) else JSONObject(fragment)
                        ProfileClassifier.walk(parsed, entryName, found)
                    } catch (_: Exception) { /* not actually valid JSON once isolated; skip */ }
                }
            }
            // Also walk the root wrapper's own Servers array explicitly (covers the case where
            // the whole document round-trips but a sub-array wasn't reached by brace-matching).
            rootWrapper?.optJSONArray("Servers")?.let { arr ->
                ProfileClassifier.walk(arr, "root configuration document", found)
            }

            val confirmed = found.values.filter { it.status == ProfileStatus.CONFIRMED }
            val partial = found.values.filter { it.status == ProfileStatus.PARTIAL }

            val allText = allTextJoined.toString()
            val remoteRefs = RemoteConfigEngine.findReferences(allText)
            val hosts = CandidateIndicators.hosts(allText)
            val ips = CandidateIndicators.ips(allText)
            val ports = CandidateIndicators.ports(allText)
            val protocols = CandidateIndicators.protocols(allText)

            val unsupportedNotes = mutableListOf<String>()
            if (dexCount == 0) unsupportedNotes.add("No classes.dex entries were found or readable; DEX-based evidence is unavailable for this APK.")
            if (confirmed.isEmpty() && partial.isEmpty() && remoteRefs.isNotEmpty()) {
                unsupportedNotes.add("No server profile objects were recovered from the APK contents, but references to a remote configuration source were found. This app likely fetches its server list at runtime rather than shipping it inside the APK; such configuration cannot be recovered by static analysis alone.")
            }
            if (confirmed.isEmpty() && partial.isEmpty() && remoteRefs.isEmpty() && dbResults.all { it.rows.isEmpty() }) {
                unsupportedNotes.add("No recognisable server configuration, remote config reference, or database record was found. The profiles may be strongly encrypted, assembled purely at runtime from separate pieces, or simply absent from this APK.")
            }
            dbResults.filter { it.openError != null }.forEach {
                unsupportedNotes.add("Database '${it.entryName}' could not be opened (${it.openError}). It may use an unsupported page format or be encrypted (e.g. SQLCipher).")
            }

            return AnalysisResult(
                apkName = displayName,
                apkSizeBytes = temp.length(),
                packageName = packageName, versionName = versionName, versionCode = versionCode,
                entryCount = entryNames.size, dexCount = dexCount, bytesScanned = scannedBytes,
                entriesFailed = failures, entriesSkippedOversize = skippedLarge, wasCancelled = cancelled,
                confirmed = confirmed, partial = partial, rootWrapper = rootWrapper,
                remoteConfigRefs = remoteRefs, dbResults = dbResults,
                candidateHosts = hosts, candidateIps = ips, candidatePorts = ports, protocolLabels = protocols,
                unsupportedNotes = unsupportedNotes
            )
        } finally {
            temp.delete()
        }
    }

    private fun scanNestedArchive(bytes: ByteArray, listener: ScanListener): String {
        val found = StringBuilder()
        try {
            ZipInputStream(ByteArrayInputStream(bytes)).use { nested ->
                var entry = nested.nextEntry
                var count = 0
                while (entry != null && count++ < MAX_NESTED_ENTRIES) {
                    if (listener.isCancelled()) break
                    if (!entry.isDirectory) {
                        try {
                            val content = readBounded(nested, 4 * 1024 * 1024)
                            if (content != null) {
                                if (entry.name.matches(Regex("classes(\\d*)\\.dex")))
                                    found.append(DexEngine.extractStrings(content).joinToString("\n")).append('\n')
                                else {
                                    found.append(PrintableStringEngine.extract(content)).append('\n')
                                    val decoded = decodeCandidate(content)
                                    if (decoded.isNotBlank()) found.append(decoded).append('\n')
                                }
                            }
                        } catch (_: Exception) { /* only this nested entry is skipped */ }
                    }
                    try { nested.closeEntry() } catch (_: Exception) { break }
                    entry = try { nested.nextEntry } catch (_: Exception) { null }
                }
            }
        } catch (_: Exception) { /* not a readable nested ZIP/JAR/APK */ }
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

    private fun decodeCandidate(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val candidates = mutableListOf<String>()
        try { candidates.add(String(bytes, Charsets.UTF_8)) } catch (_: Exception) {}
        try { candidates.add(String(GZIPInputStream(ByteArrayInputStream(bytes)).use { it.readBytes() }, Charsets.UTF_8)) } catch (_: Exception) {}
        try { candidates.add(String(InflaterInputStream(ByteArrayInputStream(bytes)).use { it.readBytes() }, Charsets.UTF_8)) } catch (_: Exception) {}
        return candidates.filter { it.count { c -> c == '{' || c == '}' || c == ':' } >= 3 }.joinToString("\n")
    }
}
