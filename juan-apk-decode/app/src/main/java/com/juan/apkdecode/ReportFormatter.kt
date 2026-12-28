package com.juan.apkdecode

/** Builds the human-readable, sectioned results screen text (spec section 8). */
object ReportFormatter {

    // Rendering every recovered profile in full, with no cap, is how a very large or heavily
    // duplicated recovery (hundreds+ of entries) turns into a multi-megabyte string handed to a
    // single TextView — slow to lay out at best, and a plausible source of an OutOfMemoryError
    // or an ANR that looks like a crash at worst. The on-screen report is capped; the JSON
    // export (JsonExporter) is not limited this way, since that file is the actual deliverable.
    private const val MAX_RENDERED_PROFILES = 250
    private const val MAX_REPORT_CHARS = 400_000

    fun format(r: AnalysisResult): String {
        val text = formatUncapped(r)
        return if (text.length > MAX_REPORT_CHARS) {
            text.substring(0, MAX_REPORT_CHARS) +
                "\n\n…[report truncated at ${MAX_REPORT_CHARS / 1000}k characters to keep the app responsive — " +
                "the exported JSON is not truncated]"
        } else text
    }

    private fun formatUncapped(r: AnalysisResult): String {
        val sb = StringBuilder()
        sb.append("JUAN APK DECODE — STATIC SERVER CONFIGURATION ANALYSIS\n")
        sb.append("========================================================\n")
        sb.append("APK file: ${r.apkName}\n")
        sb.append("APK size: ${r.apkSizeBytes / 1024} KB\n")
        sb.append("Package name: ${r.packageName ?: "unknown (manifest could not be parsed)"}\n")
        sb.append("Version: ${r.versionName ?: "unknown"} (code ${r.versionCode ?: "unknown"})\n")
        sb.append("Archive entries: ${r.entryCount}\n")
        sb.append("DEX files scanned: ${r.dexCount}\n")
        sb.append("Data scanned: ${r.bytesScanned / 1024} KB\n")
        sb.append("Entries that failed to read: ${r.entriesFailed.size}\n")
        sb.append("Entries skipped (oversized): ${r.entriesSkippedOversize}\n")
        if (r.wasCancelled) sb.append("\n*** SCAN CANCELLED BY USER — results below are partial. ***\n")
        sb.append("\n")

        if (r.oversizeEntryDetails.isNotEmpty()) {
            sb.append("ENTRIES SKIPPED AS OVERSIZED (not scanned at all — worth checking by hand)\n")
            sb.append("----------------------------------------------------------------------\n")
            r.oversizeEntryDetails.forEach { sb.append(" • $it\n") }
            if (r.entriesSkippedOversize > r.oversizeEntryDetails.size)
                sb.append(" • … ${r.entriesSkippedOversize - r.oversizeEntryDetails.size} more\n")
            sb.append("A large single file here — especially under assets/ or lib/ — is the most likely place a\n")
            sb.append("packer/protector would hide an encrypted payload this tool cannot see at all.\n\n")
        }

        if (r.nativeTunnelEngines.isNotEmpty()) {
            sb.append("NATIVE TUNNEL ENGINES DETECTED (${r.nativeTunnelEngines.size})\n")
            sb.append("--------------------------------------\n")
            sb.append("These are well-known open-source VPN/proxy implementations shipped as native libraries —\n")
            sb.append("this is ordinary multi-protocol VPN client architecture, not a packer or deliberate\n")
            sb.append("obfuscation (a packer uses a generic, unrelated loader name instead of a transparent one\n")
            sb.append("like these). The protocol logic lives in these binaries, not in Java/Kotlin, so the\n")
            sb.append("per-server values they're given at connect-time (host, port, credentials) are supplied by\n")
            sb.append("the app from data this static scan cannot see — most likely fetched from a backend at\n")
            sb.append("runtime rather than shipped inside the APK.\n")
            r.nativeTunnelEngines.forEach { sb.append(" • $it\n") }
            sb.append("\n")
        } else if (r.confirmed.isEmpty() && r.partial.isEmpty() && r.dexCount >= 20) {
            sb.append("POSSIBLE APP PROTECTION / PACKING DETECTED (heuristic, not certain)\n")
            sb.append("---------------------------------------------------------------------\n")
            sb.append("This APK has an unusually high DEX file count (${r.dexCount}) for the amount of app-specific\n")
            sb.append("content recovered, and no server-profile fields were found in cleartext anywhere, even\n")
            sb.append("though protocol keywords are present (see below). That combination — generic Android/\n")
            sb.append("AndroidX/Firebase framework strings everywhere, but nothing app-specific like class or field\n")
            sb.append("names for the server list — is the common signature of a commercial app-protection/packer\n")
            sb.append("product (e.g. one that ships a thin loader dex and keeps the real code and data encrypted,\n")
            sb.append("decrypting it only in memory at runtime). If that is what happened here, no static analysis\n")
            sb.append("tool — this one included — can recover the server list without first unpacking the app,\n")
            sb.append("which is a different, much more involved task than this one.\n\n")
        }

        if (r.dexAnalyses.isNotEmpty()) {
            sb.append("DEX CLASS / METHOD STRUCTURE (${r.dexAnalyses.size} file(s))\n----------------------------------------------\n")
            sb.append("Structural table parsing; method bodies are not fully decompiled or disassembled.\n")
            r.dexAnalyses.forEach { dex ->
                sb.append(" • ${dex.entryName}: DEX ${dex.dexVersion}, ${dex.classCount} classes, ${dex.methodCount} methods, ${dex.nativeMethodCount} native methods, ${dex.stringCount} strings\n")
                if (dex.protocolEvidence.isNotEmpty()) sb.append("   Protocol/API evidence: ${dex.protocolEvidence.joinToString(", ")}\n")
                dex.classes.take(80).forEach { c -> sb.append("   CLASS ${c.descriptor} (${c.methodCount} methods)\n") }
                dex.methods.filter { it.isNative }.take(100).forEach { m ->
                    sb.append("   NATIVE DECLARATION ${m.owner}->${m.name}${m.prototype}\n")
                }
                dex.warnings.forEach { sb.append("   NOTE: $it\n") }
            }
            val declared = r.dexAnalyses.sumOf { it.nativeMethodCount }
            sb.append("   JNI native declarations: $declared; exact exported-symbol matches: ${r.jniCorrelations.size}.\n")
            r.jniCorrelations.take(100).forEach { link ->
                sb.append("   JNI MATCH ${link.owner}->${link.method}${link.prototype} => ${link.libraryEntry} :: ${link.exportedSymbol}\n")
            }
            if (declared > r.jniCorrelations.size) sb.append("   Remaining declarations may use RegisterNatives, stripped symbols, or unavailable libraries; no exact static export match was established.\n")
            sb.append("\n")
        }

        if (r.nativeLibraries.isNotEmpty()) {
            sb.append("ELF / JNI NATIVE LIBRARY ANALYSIS (${r.nativeLibraries.size})\n")
            sb.append("------------------------------------------\n")
            sb.append("Static ELF symbol inspection only; no library was loaded or executed.\n")
            r.nativeLibraries.forEach { lib ->
                sb.append(" • ${lib.entryName} — ${lib.elfClass}, ${lib.machine}, ABI ${lib.abi}\n")
                if (lib.abiMismatch) sb.append("   WARNING: ELF machine does not match the APK ABI folder; this library may fail to load on devices for that ABI.\n")
                sb.append("   JNI_OnLoad: ${if (lib.jniOnLoad) "present" else "not exported"}\n")
                if (lib.capabilities.isNotEmpty()) sb.append("   Evidence: ${lib.capabilities.joinToString("; ")}\n")
                if (lib.jniExports.isNotEmpty()) {
                    sb.append("   JNI exports (${lib.jniExports.size}):\n")
                    lib.jniExports.take(60).forEach { sb.append("      - $it\n") }
                    if (lib.jniExports.size > 60) sb.append("      - … ${lib.jniExports.size - 60} more\n")
                }
                if (lib.relevantExports.isNotEmpty()) sb.append("   Other relevant exports: ${lib.relevantExports.joinToString(", ")}\n")
            }
            sb.append("\n")
        }

        sb.append("CONFIRMED PROFILES (${r.confirmed.size})\n--------------------------------\n")
        if (r.confirmed.isEmpty()) {
            sb.append("None recovered.\n")
        } else {
            r.confirmed.asSequence().take(MAX_RENDERED_PROFILES).forEachIndexed { i, p ->
                val f = p.fields
                sb.append("${i + 1}. ${f.optString("Name", "(unnamed)")}\n")
                sb.append("   Protocol: ${f.optString("ServerProtocol", "-")}\n")
                sb.append("   Host: ${f.optString("ServerIPHost", f.optString("SlowDNSHost", "-"))}\n")
                val ports = listOf("OpenVPNTCPPort", "OpenVPNUdpPort", "SSH_Port", "SSLPort")
                    .mapNotNull { k -> f.opt(k)?.let { "$k=$it" } }
                sb.append("   Ports: ${if (ports.isEmpty()) "-" else ports.joinToString(", ")}\n")
                val otherFields = f.keys().asSequence()
                    .filterNot { it in setOf("Name", "ServerProtocol", "ServerIPHost", "SlowDNSHost") || it in listOf("OpenVPNTCPPort", "OpenVPNUdpPort", "SSH_Port", "SSLPort") }
                    .toList()
                sb.append("   Other recovered fields: ${otherFields.joinToString(", ")}\n")
                sb.append("   Source: ${p.sourceHint}\n\n")
            }
            if (r.confirmed.size > MAX_RENDERED_PROFILES)
                sb.append("… ${r.confirmed.size - MAX_RENDERED_PROFILES} more confirmed profile(s) not shown here — see the JSON export for all of them.\n\n")
        }

        sb.append("PARTIAL PROFILES (${r.partial.size})\n-------------------------------\n")
        if (r.partial.isEmpty()) {
            sb.append("None.\n")
        } else {
            r.partial.asSequence().take(MAX_RENDERED_PROFILES).forEachIndexed { i, p ->
                sb.append("${i + 1}. ${p.fields.optString("Name", "(unnamed)")}\n")
                sb.append("   Recovered fields: ${p.fields.keys().asSequence().toList().joinToString(", ")}\n")
                sb.append("   Missing: ${p.missingFields.joinToString(", ")}\n")
                sb.append("   Reason incomplete: ${p.reason ?: "unspecified"}\n")
                sb.append("   Source: ${p.sourceHint}\n\n")
            }
            if (r.partial.size > MAX_RENDERED_PROFILES)
                sb.append("… ${r.partial.size - MAX_RENDERED_PROFILES} more partial profile(s) not shown here — see the JSON export for all of them.\n\n")
        }

        sb.append("RECOVERED TWEAKS (${r.tweaks.size})\n-----------------------------\n")
        if (r.tweaks.isEmpty()) sb.append("None recovered from readable APK data.\n") else r.tweaks.take(MAX_RENDERED_PROFILES).forEachIndexed { i, t ->
            val name = listOf("Name", "name", "Title", "title", "label").firstNotNullOfOrNull { k -> t.fields.optString(k).takeIf { it.isNotBlank() && it != "null" } } ?: "(unnamed tweak)"
            sb.append("${i + 1}. $name\n   Fields: ${t.fields.keys().asSequence().toList().joinToString(", ")}\n   Source: ${t.sourceHint}\n")
        }
        sb.append("\n")

        sb.append("NETWORK / CARRIER PROFILE NAMES FOUND (${r.networkLabels.size})\n---------------------------------------------------\n")
        if (r.networkLabels.isEmpty()) {
            sb.append("None recovered from readable APK data.\n")
        } else {
            sb.append("These are named network/carrier picker entries (e.g. a country or carrier menu) found in app data.\n")
            sb.append("IMPORTANT: no server address was recovered for these — they are NOT connectable VPN server profiles.\n")
            r.networkLabels.take(MAX_RENDERED_PROFILES).forEachIndexed { i, n ->
                val flagPart = if (n.flag.isNullOrBlank()) "" else " ${n.flag}"
                sb.append("${i + 1}. ${n.name}$flagPart\n   Source: ${n.sourceHint}\n")
            }
            if (r.networkLabels.size > MAX_RENDERED_PROFILES)
                sb.append("… ${r.networkLabels.size - MAX_RENDERED_PROFILES} more network label(s) not shown here — see the JSON export for all of them.\n")
        }
        sb.append("\n")

        sb.append("CONFIGURATION REFERENCES (${r.remoteConfigRefs.size})\n---------------------------------------\n")
        if (r.remoteConfigRefs.isEmpty()) {
            sb.append("No remote configuration endpoints detected.\n")
        } else {
            sb.append("These are endpoints the app may contact for its server list; they are NOT confirmed VPN server profiles.\n")
            r.remoteConfigRefs.forEach { sb.append(" • [${it.kind}] ${it.value}\n") }
        }
        sb.append("\n")

        if (r.dbResults.isNotEmpty()) {
            sb.append("EMBEDDED DATABASES (${r.dbResults.size})\n--------------------------------\n")
            r.dbResults.forEach { db ->
                if (db.openError != null) {
                    sb.append(" • ${db.entryName}: could not open (${db.openError})\n")
                } else {
                    sb.append(" • ${db.entryName}: ${db.findings.size} configuration-like table(s)\n")
                    db.findings.forEach { f -> sb.append("    - ${f.table}: ${f.rowCount} row(s), matched columns [${f.matchedColumns.joinToString(", ")}]\n") }
                }
            }
            sb.append("\n")
        }

        sb.append("CANDIDATE NETWORK INDICATORS (unconfirmed)\n-------------------------------------------\n")
        sb.append("Hostnames (${r.candidateHosts.size}): ${if (r.candidateHosts.isEmpty()) "none" else r.candidateHosts.take(40).joinToString(", ")}\n")
        sb.append("IPv4 addresses (${r.candidateIps.size}): ${if (r.candidateIps.isEmpty()) "none" else r.candidateIps.take(40).joinToString(", ")}\n")
        sb.append("Context-labelled ports: ${if (r.candidatePorts.isEmpty()) "none" else r.candidatePorts.joinToString(", ")}\n")
        sb.append("Protocol labels: ${if (r.protocolLabels.isEmpty()) "none" else r.protocolLabels.joinToString(", ")}\n\n")

        if (r.unsupportedNotes.isNotEmpty()) {
            sb.append("UNSUPPORTED / ENCRYPTED / UNRECOVERABLE\n----------------------------------------\n")
            r.unsupportedNotes.forEach { sb.append(" • $it\n") }
            sb.append("\n")
        }

        if (r.entriesFailed.isNotEmpty()) {
            sb.append("ENTRY READ ERRORS (scan continued past these)\n----------------------------------------------\n")
            r.entriesFailed.take(40).forEach { sb.append(" • $it\n") }
            if (r.entriesFailed.size > 40) sb.append(" • … ${r.entriesFailed.size - 40} more\n")
            sb.append("\n")
        }

        sb.append("ANALYSIS LIMITS: Static analysis only; the APK was never installed or executed. ")
        sb.append("DEX analysis reads structural class/method tables and the compiled string pool; it does not yet decompile method instruction bodies or perform data-flow analysis, so values assembled only at runtime may not appear here. ")
        sb.append("Native (.so) files are inspected for ELF headers and exported symbol names; stripped symbols, dynamically registered JNI methods, and runtime-only behavior may remain invisible. ")
        sb.append("Strongly encrypted or purely server-side configuration cannot be recovered from the APK alone.\n")
        sb.append("Use EXPORT SERVER PROFILES to save the recovered JSON. Credential-like fields are redacted in the export unless \"include real values\" is checked.\n")
        return sb.toString()
    }
}
