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
    val oversizeEntryDetails: List<String>,
    val wasCancelled: Boolean,
    val confirmed: List<RecoveredProfile>,
    val partial: List<RecoveredProfile>,
    val tweaks: List<RecoveredTweak>,
    val rootWrapper: JSONObject?,
    val remoteConfigRefs: List<RemoteConfigReference>,
    val dbResults: List<DbInspectionResult>,
    val candidateHosts: List<String>,
    val candidateIps: List<String>,
    val candidatePorts: List<Int>,
    val protocolLabels: List<String>,
    val nativeTunnelEngines: List<String>,
    val nativeLibraries: List<NativeLibraryFinding>,
    val dexAnalyses: List<DexFileAnalysis>,
    val jniCorrelations: List<JniCorrelation>,
    val unsupportedNotes: List<String>,
    val configurationEvidence: List<ConfigArtifactInspector.Finding>
)

/**
 * Basenames of well-known, legitimate open-source VPN/proxy protocol engines that modern VPN
 * clients commonly ship as native libraries (often Go binaries compiled via gomobile/gobind).
 * Finding one of these is a strong, positive explanation for why no server profile was found in
 * DEX/resource text: the protocol implementation lives here, not in Java/Kotlin, and whatever
 * per-server values it needs are almost certainly supplied to it at connect-time (a config file
 * written to disk, command-line arguments) by the app, not embedded in the binary itself. This is
 * ordinary architecture, not a sign of deliberate app protection/packing — unlike a packer, which
 * would use a generic, unrelated loader name instead of a transparent one like these.
 */
private val KNOWN_TUNNEL_ENGINE_BASENAMES = listOf(
    "xray", "v2ray", "hysteria", "hysteria1", "hysteria2", "dnstt", "openvpn", "wireguard", "wg",
    "shadowsocks", "ss-local", "trojan", "naiveproxy", "clash", "sing-box", "gost", "tuic", "juicity",
    // "gojni" is the generic gomobile/gobind Go-runtime bridge library name - it's how apps like
    // REG Tunnel VPN embed their native config-transform routine (e.g. "Libv2ray.do_()"); seeing
    // it confirms native Go code is present, even though decompiling what it actually does is a
    // disassembly task this static analyzer does not attempt.
    "gojni"
)

/**
 * Accumulates findings across every archive entry WITHOUT ever retaining an entry's extracted
 * text once it has been scanned. An earlier version of this analyzer kept every entry's text in
 * a list, and then concatenated all of it a second time into one giant StringBuilder afterwards
 * for the hostname/IP/remote-config pass. On a real APK with hundreds of resource/native-library
 * entries, that meant holding (per-entry text) + (a second full copy) + (the growing StringBuilder
 * itself re-allocating as it grows) in memory simultaneously — comfortably enough to exhaust a
 * phone's ~192MB app heap with an OutOfMemoryError, which is exactly what happened. Each entry's
 * text is now processed and thrown away immediately: only small, capped result sets survive.
 */
private class Aggregates {
    val profiles = LinkedHashMap<String, RecoveredProfile>()
    val tweaks = LinkedHashMap<String, RecoveredTweak>()
    var rootWrapper: JSONObject? = null
    private val remoteRefsMap = LinkedHashMap<String, RemoteConfigReference>()
    private val hostsSet = LinkedHashSet<String>()
    private val ipsSet = LinkedHashSet<String>()
    private val portsSet = LinkedHashSet<Int>()
    private val protocolsSet = LinkedHashSet<String>()
    val configurationEvidence = LinkedHashMap<String, ConfigArtifactInspector.Finding>()

    companion object {
        private const val MAX_INDICATORS = 150
        private const val MAX_REFS = 200
    }

    /** Scans one entry's extracted text for everything this analyzer looks for, then lets the
     *  text (and any fragments cut from it) be garbage-collected — nothing from it is retained
     *  beyond the small aggregates below. */
    fun ingestText(entryName: String, text: String) {
        if (text.isEmpty()) return
        // Autonomous decode pass: feed the original plus bounded decoded/decompressed candidates
        // through the same classifiers. This keeps every recovered value tied to its source file.
        ingestTextCore(entryName, text)
        AutoDecodeBot.expand(text).forEach { candidate ->
            ingestTextCore("$entryName [${candidate.method}]", candidate.text)
        }
    }

    private fun ingestTextCore(entryName: String, text: String) {
        if (text.isEmpty()) return
        ProfileUriEngine.parseText(text, entryName).forEach { p ->
            val key = p.fields.optString("URI", p.fields.optString("Name"))
            val old = profiles[key]
            if (old == null || (old.status == ProfileStatus.PARTIAL && p.status == ProfileStatus.CONFIRMED)) profiles[key] = p
        }
        if (rootWrapper == null) rootWrapper = ProfileClassifier.findRootWrapper(text)
        JsonFragmentFinder.findJsonObjects(text).forEach { fragment ->
            try {
                val parsed = if (fragment.trim().startsWith("[")) JSONArray(fragment) else JSONObject(fragment)
                ProfileClassifier.walk(parsed, entryName, profiles)
                TweakClassifier.walk(parsed, entryName, tweaks)
            } catch (_: Exception) { /* not actually valid JSON once isolated; skip */ }
        }
        if (remoteRefsMap.size < MAX_REFS) {
            RemoteConfigEngine.findReferences(text).forEach { ref ->
                if (remoteRefsMap.size < MAX_REFS) remoteRefsMap.putIfAbsent(ref.value, ref)
            }
        }
        if (hostsSet.size < MAX_INDICATORS) {
            for (h in CandidateIndicators.hosts(text)) {
                if (hostsSet.size >= MAX_INDICATORS) break
                hostsSet.add(h)
            }
        }
        if (ipsSet.size < MAX_INDICATORS) {
            for (ip in CandidateIndicators.ips(text)) {
                if (ipsSet.size >= MAX_INDICATORS) break
                ipsSet.add(ip)
            }
        }
        if (portsSet.size < MAX_INDICATORS) {
            for (p in CandidateIndicators.ports(text)) {
                if (portsSet.size >= MAX_INDICATORS) break
                portsSet.add(p)
            }
        }
        for (proto in CandidateIndicators.protocols(text)) protocolsSet.add(proto)
    }

    /** Same as [ingestText] but for data already parsed as JSON (e.g. database rows) — skips a
     *  pointless stringify-then-reparse round trip. */
    fun ingestJson(sourceHint: String, value: Any?) {
        ProfileClassifier.walk(value, sourceHint, profiles)
        TweakClassifier.walk(value, sourceHint, tweaks)
    }

    fun hosts() = hostsSet.toList()
    fun ips() = ipsSet.toList()
    fun ports() = portsSet.toList()
    fun protocols() = protocolsSet.toList()
    fun remoteRefs() = remoteRefsMap.values.toList()
}

/**
 * The analysis engines (A–H from the spec), run against one APK file. Each "engine" below is a
 * clearly separated pass; a failure in one does not stop the others. Nothing here installs or
 * executes the APK: entries are only read as bytes.
 */
object Analyzer {

    // Kept well under a typical phone's default app heap (often ~192MB) with headroom for the
    // rest of the pipeline. A DEX file's *string pool* is what's actually read into memory as
    // Java strings (roughly 2 bytes/char), so even 16MB of source bytes can become well over
    // 16MB of String objects — these caps intentionally stay conservative.
    private const val MAX_ENTRY_BYTES_DEX = 16 * 1024 * 1024
    private const val MAX_ENTRY_BYTES_DEFAULT = 3 * 1024 * 1024
    private const val MAX_ENTRY_BYTES_ASSETS = 24 * 1024 * 1024
    private const val MAX_ENTRY_BYTES_NATIVE = 48 * 1024 * 1024
    private const val MAX_NESTED_ENTRY_BYTES = 2 * 1024 * 1024
    private const val MAX_NESTED_ENTRIES = 500
    private const val MAX_COMPRESSION_RATIO = 300 // guards against a crafted entry claiming an
    // enormous uncompressed size for a tiny compressed one (a "zip-bomb" style entry).

    fun analyze(context: Context, uri: Uri, displayName: String, listener: ScanListener): AnalysisResult =
        analyzeFromStream(context, displayName, listener) {
            context.contentResolver.openInputStream(uri) ?: error("Cannot open the selected APK")
        }

    /** Scans an APK already installed on this device, using its readable source APK path. */
    fun analyzeInstalledFile(context: Context, apkFile: File, displayName: String, listener: ScanListener): AnalysisResult {
        require(apkFile.isFile && apkFile.canRead()) { "Installed APK file is not readable" }
        return analyzeFromStream(context, displayName, listener) { apkFile.inputStream() }
    }

    private fun analyzeFromStream(
        context: Context,
        displayName: String,
        listener: ScanListener,
        openInput: () -> java.io.InputStream
    ): AnalysisResult {
        val temp = File(context.cacheDir, "inspect-${System.currentTimeMillis()}.apk")
        openInput().use { input ->
            temp.outputStream().use { input.copyTo(it) }
        }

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

            val agg = Aggregates()
            val entryNames = mutableListOf<String>()
            val failures = mutableListOf<String>()
            val dbResults = mutableListOf<DbInspectionResult>()
            var dexCount = 0
            var scannedBytes = 0L
            var skippedLarge = 0
            val oversizeDetails = mutableListOf<String>()
            val nativeTunnelEngines = mutableListOf<String>()
            val unsupportedNotesEarly = mutableListOf<String>()
            val nativeLibraries = mutableListOf<NativeLibraryFinding>()
            val dexAnalyses = mutableListOf<DexFileAnalysis>()
            var cancelled = false

            ZipFile(temp).use { apk ->
                val allEntries = java.util.Collections.list(apk.entries()).filter { !it.isDirectory }
                val total = allEntries.size

                // A split APK bundle (.apks/.xapk, or a base.apk with sibling split_*.apk files
                // extracted together) contains several *.apk entries rather than classes.dex /
                // lib/ / res/ directly. This file's own native libraries - and therefore any
                // native config-transform routine like REG Tunnel's "Libv2ray.do_()" - can live
                // in a DIFFERENT split than the one actually opened. Detect and say so plainly
                // rather than silently reporting "no native libraries" when a split was missed.
                val innerApkEntries = allEntries.filter { it.name.endsWith(".apk", ignoreCase = true) }
                val isSplitBundle = innerApkEntries.size >= 2

                if (isSplitBundle) {
                    unsupportedNotesEarly.add(
                        "This file looks like a split APK bundle (.apks/.xapk), not a single APK: " +
                        "it contains ${innerApkEntries.size} inner .apk entries (${innerApkEntries.take(10).joinToString { it.name }}" +
                        (if (innerApkEntries.size > 10) ", ..." else "") + "). " +
                        "Each split is analyzed separately below as its own nested archive; a native library " +
                        "(e.g. an ABI-specific split carrying libv2ray.so/libgojni.so) that lives in a split " +
                        "other than base.apk will only be found if that split's own entries are large enough " +
                        "to be scanned (see per-entry size limits in ANALYSIS LIMITS) - for best results, open " +
                        "each split .apk individually as well if this summary looks incomplete."
                    )
                }
                for ((index, entry) in allEntries.withIndex()) {
                    if (listener.isCancelled()) { cancelled = true; break }
                    entryNames.add(entry.name)
                    val isDex = entry.name.matches(Regex("classes(\\d*)\\.dex"))
                    if (entry.name.startsWith("lib/") && entry.name.endsWith(".so")) {
                        val baseName = entry.name.substringAfterLast('/').removePrefix("lib").removeSuffix(".so").lowercase()
                        KNOWN_TUNNEL_ENGINE_BASENAMES.firstOrNull { baseName.contains(it) }?.let {
                            val label = "${entry.name} (${it})"
                            if (label !in nativeTunnelEngines) nativeTunnelEngines.add(label)
                        }
                    }
                    listener.onProgress(
                        ScanProgress(
                            engine = when {
                                isDex -> "DEX analysis"
                                entry.name.startsWith("lib/") -> "Native library engine"
                                entry.name.startsWith("res/") || entry.name.startsWith("assets/") -> "Resource engine"
                                else -> "Archive engine"
                            },
                            currentFile = entry.name, processed = index, total = total,
                            confirmed = agg.profiles.values.count { it.status == ProfileStatus.CONFIRMED },
                            partial = agg.profiles.values.count { it.status == ProfileStatus.PARTIAL },
                            failed = failures.size
                        )
                    )
                    try {
                        if (entry.size > 0 && entry.compressedSize > 0 &&
                            entry.size / entry.compressedSize > MAX_COMPRESSION_RATIO
                        ) {
                            failures.add("${entry.name}: rejected (extreme compression ratio, possible zip bomb)")
                            continue
                        }
                        // assets/ is the most likely place a packer/protector hides its real,
                        // encrypted payload (the thing actually worth seeing if present), so it
                        // gets a higher cap than other resource/library entries.
                        val limit = when {
                            isDex -> MAX_ENTRY_BYTES_DEX
                            entry.name.startsWith("assets/") -> MAX_ENTRY_BYTES_ASSETS
                            entry.name.startsWith("lib/") && entry.name.endsWith(".so") -> MAX_ENTRY_BYTES_NATIVE
                            else -> MAX_ENTRY_BYTES_DEFAULT
                        }
                        val bytes = apk.getInputStream(entry).use { readBounded(it, limit) }
                        if (bytes == null) {
                            skippedLarge++
                            if (oversizeDetails.size < 50) {
                                val sizeKb = if (entry.size > 0) "${entry.size / 1024}KB" else "unknown size"
                                oversizeDetails.add("${entry.name} ($sizeKb, over the ${limit / (1024 * 1024)}MB cap for this entry type)")
                            }
                            continue
                        }
                        scannedBytes += bytes.size
                        val configFinding: ConfigArtifactInspector.Finding? =
                            ConfigArtifactInspector.inspect(entry.name, bytes)
                        if (configFinding != null && !configurationEvidence.containsKey(entry.name)) {
                            configurationEvidence[entry.name] = configFinding
                        }
                        if (entry.name.startsWith("lib/") && entry.name.endsWith(".so")) {
                            NativeElfEngine.inspect(entry.name, bytes)?.let { nativeLibraries.add(it) }
                        }
                        when {
                            isDex -> {
                                dexCount++
                                DexStructureEngine.analyze(entry.name, bytes)?.let { dex ->
                                    dexAnalyses.add(dex)
                                    val structuralEvidence = buildString {
                                        dex.classes.forEach { append(it.descriptor).append('\n') }
                                        dex.methods.forEach { append(it.owner).append(' ').append(it.name).append(' ').append(it.prototype).append('\n') }
                                        dex.protocolEvidence.forEach { append(it).append('\n') }
                                    }
                                    agg.ingestText(entry.name + " (DEX class/method metadata)", structuralEvidence)
                                }
                                agg.ingestText(entry.name, DexEngine.extractStrings(bytes).joinToString("\n"))
                            }
                            entry.name.endsWith(".zip", true) || entry.name.endsWith(".jar", true) || entry.name.endsWith(".apk", true) -> {
                                scanNestedArchive(bytes, listener) { nestedText -> agg.ingestText(entry.name, nestedText) }
                            }
                            DbEngine.looksLikeSqlite(bytes) -> {
                                val result = DbEngine.inspect(bytes, context.cacheDir, entry.name)
                                if (result != null) {
                                    dbResults.add(result)
                                    result.rows.forEach { row -> agg.ingestJson(entry.name, row) }
                                }
                            }
                            entry.name.startsWith("assets/") && entry.name.endsWith(".dat", true) -> {
                                // Large binary data assets (for example geoip.dat/geosite.dat)
                                // are now read under the 24 MB asset cap. Extract only a bounded
                                // amount of printable text: decoding the entire binary as UTF-8
                                // or attempting decompression adds memory pressure and noise.
                                val printable = PrintableStringEngine.extract(bytes, maxChars = 300_000)
                                if (printable.isNotBlank()) {
                                    agg.ingestText(entry.name, printable)
                                    val encodedFinds = EncodingEngine.findEncodedPayloads(printable)
                                    if (encodedFinds.isNotBlank()) agg.ingestText(entry.name, encodedFinds)
                                }
                            }
                            else -> {
                                val decoded = decodeCandidate(bytes)
                                if (decoded.isNotBlank()) agg.ingestText(entry.name, decoded)
                                val printable = PrintableStringEngine.extract(bytes)
                                if (printable.isNotBlank()) {
                                    agg.ingestText(entry.name, printable)
                                    val encodedFinds = EncodingEngine.findEncodedPayloads(printable)
                                    if (encodedFinds.isNotBlank()) agg.ingestText(entry.name, encodedFinds)
                                }
                            }
                        }
                    } catch (e: ZipException) {
                        failures.add("${entry.name}: ${e.javaClass.simpleName} (unsupported or corrupt compression)")
                    } catch (e: Exception) {
                        failures.add("${entry.name}: ${e.javaClass.simpleName}")
                    }
                }
            }

            listener.onProgress(
                ScanProgress(
                    "Classifying results", "", entryNames.size, entryNames.size,
                    agg.profiles.values.count { it.status == ProfileStatus.CONFIRMED },
                    agg.profiles.values.count { it.status == ProfileStatus.PARTIAL },
                    failures.size
                )
            )

            // Also walk the root wrapper's own Servers array explicitly (covers the case where
            // the whole document round-trips but a sub-array wasn't reached by brace-matching).
            agg.rootWrapper?.optJSONArray("Servers")?.let { arr ->
                agg.ingestJson("root configuration document", arr)
            }

            val jniCorrelations = JniCorrelationEngine.correlate(dexAnalyses, nativeLibraries)
            val confirmed = agg.profiles.values.filter { it.status == ProfileStatus.CONFIRMED }
            val partial = agg.profiles.values.filter { it.status == ProfileStatus.PARTIAL }
            val remoteRefs = agg.remoteRefs()

            val unsupportedNotes = mutableListOf<String>()
            if (agg.configurationEvidence.isNotEmpty()) {
                unsupportedNotes.add("Configuration asset evidence: ${agg.configurationEvidence.size} template/opaque item(s) were identified. See CONFIGURATION ASSET EVIDENCE for exact files and why they are not confirmed server profiles.")
            }
            unsupportedNotes.addAll(unsupportedNotesEarly)
            if (dexCount == 0) unsupportedNotes.add("No classes.dex entries were found or readable; DEX-based evidence is unavailable for this APK.")
            if (confirmed.isEmpty() && partial.isEmpty() && remoteRefs.isNotEmpty()) {
                unsupportedNotes.add("No server profile objects were recovered from the APK contents, but references to a remote configuration source were found. This app likely fetches its server list at runtime rather than shipping it inside the APK; such configuration cannot be recovered by static analysis alone.")
            }
            if (confirmed.isEmpty() && partial.isEmpty() && remoteRefs.isEmpty() && dbResults.all { it.rows.isEmpty() }) {
                unsupportedNotes.add("No recognisable server configuration, remote config reference, or database record was found. The profiles may be strongly encrypted, assembled purely at runtime from separate pieces, or simply absent from this APK.")
            }
            if (nativeTunnelEngines.isNotEmpty() && confirmed.isEmpty() && partial.isEmpty()) {
                unsupportedNotes.add(
                    "This app ships ${nativeTunnelEngines.size} known open-source VPN/proxy engine(s) as native " +
                        "libraries (see NATIVE TUNNEL ENGINES below). That is ordinary architecture for a " +
                        "multi-protocol VPN client, not a sign of deliberate app protection — but it does mean " +
                        "the protocol implementation lives in those binaries, not in Java/Kotlin, and the " +
                        "per-server values they need (host, port, credentials) are almost certainly supplied to " +
                        "them at connect-time from data this static scan cannot see."
                )
            }
            dbResults.filter { it.openError != null }.forEach {
                unsupportedNotes.add("Database '${it.entryName}' could not be opened (${it.openError}). It may use an unsupported page format or be encrypted (e.g. SQLCipher).")
            }

            return AnalysisResult(
                apkName = displayName,
                apkSizeBytes = temp.length(),
                packageName = packageName, versionName = versionName, versionCode = versionCode,
                entryCount = entryNames.size, dexCount = dexCount, bytesScanned = scannedBytes,
                entriesFailed = failures, entriesSkippedOversize = skippedLarge,
                oversizeEntryDetails = oversizeDetails, wasCancelled = cancelled,
                confirmed = confirmed, partial = partial, tweaks = agg.tweaks.values.toList(), rootWrapper = agg.rootWrapper,
                remoteConfigRefs = remoteRefs, dbResults = dbResults,
                candidateHosts = agg.hosts(), candidateIps = agg.ips(), candidatePorts = agg.ports(),
                protocolLabels = agg.protocols(), nativeTunnelEngines = nativeTunnelEngines,
                nativeLibraries = nativeLibraries, dexAnalyses = dexAnalyses, jniCorrelations = jniCorrelations, unsupportedNotes = unsupportedNotes,
                configurationEvidence = agg.configurationEvidence.values.toList()
            )
        } finally {
            temp.delete()
        }
    }

    /** Streams each nested entry's extracted text to [onText] immediately rather than building
     *  and returning one large accumulated string. */
    private fun scanNestedArchive(bytes: ByteArray, listener: ScanListener, onText: (String) -> Unit) {
        try {
            ZipInputStream(ByteArrayInputStream(bytes)).use { nested ->
                var entry = nested.nextEntry
                var count = 0
                while (entry != null && count++ < MAX_NESTED_ENTRIES) {
                    if (listener.isCancelled()) break
                    if (!entry.isDirectory) {
                        try {
                            val content = readBounded(nested, MAX_NESTED_ENTRY_BYTES)
                            if (content != null) {
                                if (entry.name.matches(Regex("classes(\\d*)\\.dex"))) {
                                    onText(DexEngine.extractStrings(content).joinToString("\n"))
                                } else {
                                    val printable = PrintableStringEngine.extract(content)
                                    if (printable.isNotBlank()) onText(printable)
                                    val decoded = decodeCandidate(content)
                                    if (decoded.isNotBlank()) onText(decoded)
                                }
                            }
                        } catch (_: Exception) { /* only this nested entry is skipped */ }
                    }
                    try { nested.closeEntry() } catch (_: Exception) { break }
                    entry = try { nested.nextEntry } catch (_: Exception) { null }
                }
            }
        } catch (_: Exception) { /* not a readable nested ZIP/JAR/APK */ }
    }

    private fun readBounded(input: java.io.InputStream, limit: Int): ByteArray? {
        val out = ByteArrayOutputStream(minOf(limit, 65536))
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
