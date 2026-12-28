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
data class DecodeStageFinding(
    val sourceEntry: String,
    val method: String,
    val depth: Int,
    val outputCharacters: Int,
    val outputKind: String
)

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
    val configurationEvidence: List<ConfigArtifactInspector.Finding>,
    val decodeStages: List<DecodeStageFinding>
)

/**
 * Basenames of well-known, legitimate open-source VPN/proxy protocol engines that modern VPN
 * clients commonly ship as native libraries (often Go binaries compiled via gomobile/gobind).
 * Finding one of these is a strong, positive explanation for why no server profile was found in
 * DEX/resource text: the protocol implementation lives here, not in Java/Kotlin, and per-server
 * values may be supplied to it at connect-time (a config file written to disk or command-line
 * arguments) by the app. This is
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
    val decodeStages = LinkedHashMap<String, DecodeStageFinding>()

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
            if (decodeStages.size < 1000) {
                val lower = candidate.text.lowercase()
                val kind = when {
                    lower.contains("serveriphost") || lower.contains("v2rayaddress") -> "VPN profile/schema text"
                    lower.contains("vless://") || lower.contains("vmess://") || lower.contains("trojan://") || lower.contains("ss://") -> "VPN share URI"
                    lower.trimStart().startsWith("{") || lower.trimStart().startsWith("[") -> "JSON-like text"
                    lower.contains("remote ") && lower.contains("proto ") -> "OpenVPN-like text"
                    else -> "Configuration-related text"
                }
                val key = "$entryName|${candidate.method}|${candidate.text.hashCode()}"
                if (!decodeStages.containsKey(key)) decodeStages[key] = DecodeStageFinding(entryName, candidate.method, candidate.depth, candidate.text.length, kind)
            }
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
                if (remoteRefsMap.size < MAX_REFS) if (!remoteRefsMap.containsKey(ref.value)) remoteRefsMap[ref.value] = ref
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
    private const val MAX_ENTRY_BYTES_ASSETS = 10 * 1024 * 1024
    private const val MAX_ENTRY_BYTES_ARCHIVE = 32 * 1024 * 1024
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
                            entry.name.endsWith(".zip", true) || entry.name.endsWith(".jar", true) || entry.name.endsWith(".apk", true) -> MAX_ENTRY_BYTES_ARCHIVE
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
                        ConfigArtifactInspector.inspect(entry.name, bytes)?.let { finding ->
                            if (!agg.configurationEvidence.containsKey(entry.name)) agg.configurationEvidence[entry.name] = finding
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
                                        dex.codeEvidence.forEach { code ->
                                            append(code.owner).append("->").append(code.methodName).append('\n')
                                            code.stringReferences.forEach { append(it).append('\n') }
                                            code.methodCalls.forEach { append(it).append('\n') }
                                            code.fieldReferences.forEach { append(it).append('\n') }
                                        }
                                    }
                                    agg.ingestText(entry.name + " (DEX class/method metadata)", structuralEvidence)
                                }
                                agg.ingestText(entry.name, DexEngine.extractStrings(bytes).joinToString("\n"))
                            }
                            entry.name.endsWith(".zip", true) || entry.name.endsWith(".jar", true) || entry.name.endsWith(".apk", true) || isZipPayload(bytes) -> {
                                scanNestedArchive(bytes, listener, { nestedName, reason ->
                                    if (reason.contains("safety cap") || reason.contains("exceeds") || reason.contains("entry-count limit")) skippedLarge++
                                    else failures.add("${entry.name}!/$nestedName: $reason")
                                    if (oversizeDetails.size < 50) oversizeDetails.add("${entry.name}!/$nestedName ($reason)")
                                }) { nestedName, nestedBytes ->
                                    val source = "${entry.name}!/$nestedName"
                                    ConfigArtifactInspector.inspect(source, nestedBytes)?.let { finding ->
                                        if (!agg.configurationEvidence.containsKey(source)) agg.configurationEvidence[source] = finding
                                    }
                                    when {
                                        nestedName.matches(Regex("classes(\\d*)\\.dex")) -> {
                                            DexStructureEngine.analyze(source, nestedBytes)?.let { dex ->
                                                dexAnalyses.add(dex)
                                                val evidence = buildString {
                                                    dex.classes.forEach { append(it.descriptor).append('\n') }
                                                    dex.methods.forEach { append(it.owner).append(' ').append(it.name).append(' ').append(it.prototype).append('\n') }
                                                    dex.codeEvidence.forEach { code ->
                                                        append(code.owner).append("->").append(code.methodName).append('\n')
                                                        code.stringReferences.forEach { append(it).append('\n') }
                                                        code.methodCalls.forEach { append(it).append('\n') }
                                                        code.fieldReferences.forEach { append(it).append('\n') }
                                                    }
                                                    dex.protocolEvidence.forEach { append(it).append('\n') }
                                                }
                                                agg.ingestText("$source (DEX code references)", evidence)
                                            }
                                            agg.ingestText(source, DexEngine.extractStrings(nestedBytes).joinToString("\n"))
                                        }
                                        nestedName.startsWith("lib/") && nestedName.endsWith(".so") -> {
                                            val baseName = nestedName.substringAfterLast('/').removePrefix("lib").removeSuffix(".so").lowercase()
                                            KNOWN_TUNNEL_ENGINE_BASENAMES.firstOrNull { baseName.contains(it) }?.let { engine ->
                                                val label = "$source ($engine)"
                                                if (label !in nativeTunnelEngines) nativeTunnelEngines.add(label)
                                            }
                                            NativeElfEngine.inspect(source, nestedBytes)?.let { nativeLibraries.add(it) }
                                            val printable = PrintableStringEngine.extract(nestedBytes)
                                            if (printable.isNotBlank()) agg.ingestText(source, printable)
                                        }
                                        else -> {
                                            val decoded = decodeCandidate(nestedBytes)
                                            if (decoded.isNotBlank()) agg.ingestText(source, decoded)
                                            val printable = PrintableStringEngine.extract(nestedBytes)
                                            if (printable.isNotBlank()) agg.ingestText(source, printable)
                                        }
                                    }
                                }
                            }
                            DbEngine.looksLikeSqlite(bytes) -> {
                                val result = DbEngine.inspect(bytes, context.cacheDir, entry.name)
                                if (result != null) {
                                    dbResults.add(result)
                                    result.rows.forEach { row -> agg.ingestJson(entry.name, row) }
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
                unsupportedNotes.add("No server profile objects were recovered from the APK contents, but references to a remote configuration source were found. The reference may be used to fetch configuration at runtime; static evidence alone cannot establish whether it supplies the active server list.")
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
                        "per-server values they need (host, port, credentials) may be supplied to " +
                        "them at connect-time from runtime or remote data this static scan cannot see."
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
                configurationEvidence = agg.configurationEvidence.values.toList(),
                decodeStages = agg.decodeStages.values.toList()
            )
        } finally {
            temp.delete()
        }
    }

    /** Scans nested archives while retaining the true inner source path for every finding. */
    private fun scanNestedArchive(
        bytes: ByteArray,
        listener: ScanListener,
        onSkipped: (String, String) -> Unit,
        onEntry: (String, ByteArray) -> Unit
    ) {
        try {
            ZipInputStream(ByteArrayInputStream(bytes)).use { nested ->
                var entry = nested.nextEntry
                if (entry == null) onSkipped("<archive>", "not a readable nested ZIP/JAR/APK archive")
                var count = 0
                var totalBytes = 0L
                while (entry != null && count++ < MAX_NESTED_ENTRIES) {
                    if (listener.isCancelled()) break
                    if (!entry.isDirectory) {
                        val limit = when {
                            entry.name.matches(Regex("classes(\\d*)\\.dex")) -> MAX_ENTRY_BYTES_DEX
                            entry.name.startsWith("assets/") -> MAX_ENTRY_BYTES_ASSETS
                            entry.name.startsWith("lib/") && entry.name.endsWith(".so") -> MAX_ENTRY_BYTES_NATIVE
                            else -> MAX_NESTED_ENTRY_BYTES
                        }
                        try {
                            val content = readBounded(nested, limit)
                            if (content != null) {
                                totalBytes += content.size
                                if (totalBytes > 64L * 1024 * 1024) {
                                    onSkipped(entry.name, "nested archive cumulative 64MB output safety cap reached")
                                    break
                                }
                                onEntry(entry.name, content)
                            } else {
                                val size = if (entry.size >= 0) "${entry.size} bytes" else "unknown size"
                                onSkipped(entry.name, "nested entry exceeds ${limit / (1024 * 1024)}MB safety cap; declared size $size")
                                // Do not closeEntry() after a cap is hit: ZipInputStream.closeEntry()
                                // drains the rest of the compressed member and can defeat the cap.
                                break
                            }
                        } catch (error: Exception) {
                            onSkipped(entry.name, "nested entry read failed: ${error.javaClass.simpleName}")
                            break
                        }
                    }
                    try { nested.closeEntry() } catch (_: Exception) {
                        onSkipped(entry.name, "nested archive entry could not be closed")
                        break
                    }
                    entry = try { nested.nextEntry } catch (_: Exception) { null }
                }
                if (entry != null && count > MAX_NESTED_ENTRIES && !listener.isCancelled()) {
                    onSkipped(entry.name, "nested archive entry-count limit of $MAX_NESTED_ENTRIES reached")
                }
            }
        } catch (error: Exception) {
            onSkipped("<archive>", "nested archive scan failed: ${error.javaClass.simpleName}")
        }
    }

    private fun isZipPayload(bytes: ByteArray): Boolean {
        if (bytes.size < 4 || bytes[0] != 'P'.code.toByte() || bytes[1] != 'K'.code.toByte()) return false
        val third = bytes[2].toInt() and 0xff
        val fourth = bytes[3].toInt() and 0xff
        return (third == 3 && fourth == 4) || (third == 5 && fourth == 6) || (third == 7 && fourth == 8)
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
        // This is a convenience pass, not the primary bounded streaming scanner. Never create
        // arbitrarily large Strings or call readBytes() on attacker-controlled compressed data.
        val maxTextBytes = 2 * 1024 * 1024
        val candidates = mutableListOf<String>()
        if (bytes.size <= maxTextBytes) candidates.add(String(bytes, Charsets.UTF_8))
        fun decompressBounded(gzip: Boolean): ByteArray? = runCatching {
            val stream = if (gzip) GZIPInputStream(ByteArrayInputStream(bytes))
                else InflaterInputStream(ByteArrayInputStream(bytes))
            stream.use { input ->
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > maxTextBytes) throw IllegalStateException("decompressed entry exceeds limit")
                    out.write(buffer, 0, count)
                }
                out.toByteArray()
            }
        }.getOrNull()
        decompressBounded(true)?.let { candidates.add(String(it, Charsets.UTF_8)) }
        decompressBounded(false)?.let { candidates.add(String(it, Charsets.UTF_8)) }
        return candidates.filter { candidate ->
            candidate.count { c -> c == '{' || c == '}' || c == ':' } >= 3 &&
                candidate.none { it == '\u0000' }
        }.distinct().joinToString("\n")
    }
}
