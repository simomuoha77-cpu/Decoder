package com.juan.apkdecode

import org.json.JSONArray
import org.json.JSONObject

/**
 * Builds the exported JSON. The "Servers" array and any root metadata fields follow the exact
 * field names of the reference schema (MM TUNNEL_result) with original values preserved verbatim
 * — nothing is renamed, reformatted, or fabricated. Extraction provenance (what this tool found
 * versus could not find) is kept under a separate, clearly-named key so it never collides with
 * fields a VPN client app would actually read from this file.
 */
object JsonExporter {

    fun build(result: AnalysisResult, includeSensitiveValues: Boolean): JSONObject {
        val out = JSONObject()

        // Preserve root-level metadata exactly as found (Version, DefOVPNUser, Telegram, ...).
        result.rootWrapper?.let { wrapper ->
            for (key in ProfileSchema.ROOT_METADATA_FIELDS) {
                if (wrapper.has(key)) {
                    val value = wrapper.opt(key)
                    out.put(key, if (includeSensitiveValues) value else ProfileClassifier.redactValue(key, value))
                }
            }
        }

        val servers = JSONArray()
        result.confirmed.forEach { profile ->
            servers.put(if (includeSensitiveValues) profile.fields else ProfileClassifier.redacted(profile.fields))
        }
        out.put("Servers", servers)

        val tweaks = JSONArray()
        result.tweaks.forEach { tweak ->
            tweaks.put(if (includeSensitiveValues) tweak.fields else ProfileClassifier.redacted(tweak.fields))
        }
        out.put("Tweaks", tweaks)

        // Named network/carrier picker entries (Name + Flag only). Kept under its own key,
        // never merged into "Servers" — these have no recovered host/port and are NOT
        // connectable VPN server profiles, just a recovered list of names the app shows the user.
        val networkLabels = JSONArray()
        result.networkLabels.forEach { label ->
            val entry = JSONObject()
            entry.put("name", label.name)
            entry.put("flag", label.flag ?: JSONObject.NULL)
            entry.put("sourceEntry", label.sourceHint)
            networkLabels.put(entry)
        }
        out.put("NetworkLabels", networkLabels)

        val partialArray = JSONArray()
        result.partial.forEach { profile ->
            val entry = JSONObject()
            entry.put("fields", if (includeSensitiveValues) profile.fields else ProfileClassifier.redacted(profile.fields))
            entry.put("missingFields", JSONArray(profile.missingFields))
            entry.put("reason", profile.reason ?: JSONObject.NULL)
            entry.put("sourceEntry", profile.sourceHint)
            partialArray.put(entry)
        }

        val remoteArray = JSONArray()
        result.remoteConfigRefs.forEach { ref ->
            val entry = JSONObject()
            entry.put("reference", ref.value)
            entry.put("kind", ref.kind)
            remoteArray.put(entry)
        }

        val meta = JSONObject()
        meta.put("tool", "JUAN APK DECODE")
        meta.put("apkFileName", result.apkName)
        meta.put("apkSizeBytes", result.apkSizeBytes)
        meta.put("packageName", result.packageName ?: JSONObject.NULL)
        meta.put("versionName", result.versionName ?: JSONObject.NULL)
        meta.put("versionCode", result.versionCode ?: JSONObject.NULL)
        meta.put("archiveEntryCount", result.entryCount)
        meta.put("dexFilesScanned", result.dexCount)
        meta.put("bytesScanned", result.bytesScanned)
        meta.put("entryReadFailures", result.entriesFailed.size)
        meta.put("entriesSkippedOversize", result.entriesSkippedOversize)
        meta.put("scanCancelledEarly", result.wasCancelled)
        meta.put("confirmedProfileCount", result.confirmed.size)
        meta.put("partialProfileCount", result.partial.size)
        meta.put("recoveredTweakCount", result.tweaks.size)
        meta.put("networkLabelCount", result.networkLabels.size)
        meta.put("recoveredTweaks", JSONArray().apply { result.tweaks.forEach { t -> put(JSONObject().put("fields", if (includeSensitiveValues) t.fields else ProfileClassifier.redacted(t.fields)).put("sourceEntry", t.sourceHint)) } })
        val nativeArray = JSONArray()
        result.nativeLibraries.forEach { lib ->
            val item = JSONObject()
            item.put("entry", lib.entryName)
            item.put("abi", lib.abi)
            item.put("elfClass", lib.elfClass)
            item.put("machine", lib.machine)
            item.put("abiMismatch", lib.abiMismatch)
            item.put("jniOnLoad", lib.jniOnLoad)
            item.put("jniExports", JSONArray(lib.jniExports))
            item.put("relevantExports", JSONArray(lib.relevantExports))
            item.put("capabilities", JSONArray(lib.capabilities))
            nativeArray.put(item)
        }
        meta.put("nativeLibraryAnalysis", nativeArray)
        val dexArray = JSONArray()
        result.dexAnalyses.forEach { dex ->
            val item = JSONObject()
            item.put("entry", dex.entryName)
            item.put("dexVersion", dex.dexVersion)
            item.put("checksum", dex.checksum)
            item.put("stringCount", dex.stringCount)
            item.put("classCount", dex.classCount)
            item.put("methodCount", dex.methodCount)
            item.put("nativeMethodCount", dex.nativeMethodCount)
            item.put("protocolEvidence", JSONArray(dex.protocolEvidence))
            item.put("warnings", JSONArray(dex.warnings))
            val classes = JSONArray()
            dex.classes.forEach { c -> classes.put(JSONObject().put("descriptor", c.descriptor).put("accessFlags", c.accessFlags).put("methodCount", c.methodCount)) }
            item.put("classes", classes)
            val methods = JSONArray()
            dex.methods.forEach { m -> methods.put(JSONObject().put("owner", m.owner).put("name", m.name).put("prototype", m.prototype).put("accessFlags", m.accessFlags).put("codeOffset", m.codeOffset).put("native", m.isNative)) }
            item.put("methods", methods)
            dexArray.put(item)
        }
        meta.put("dexStructuralAnalysis", dexArray)
        val jniMatches = JSONArray()
        result.jniCorrelations.forEach { match ->
            jniMatches.put(JSONObject().put("owner", match.owner).put("method", match.method)
                .put("prototype", match.prototype).put("libraryEntry", match.libraryEntry)
                .put("exportedSymbol", match.exportedSymbol))
        }
        meta.put("jniExportCorrelations", jniMatches)
        meta.put("partialProfiles", partialArray)
        meta.put("remoteConfigurationReferences", remoteArray)
        meta.put("sensitiveValuesIncluded", includeSensitiveValues)
        meta.put(
            "extractionStatus",
            when {
                result.confirmed.isNotEmpty() -> "CONFIRMED_PROFILES_RECOVERED"
                result.partial.isNotEmpty() -> "PARTIAL_PROFILES_ONLY"
                result.remoteConfigRefs.isNotEmpty() -> "REMOTE_ONLY_NOT_STATICALLY_RECOVERABLE"
                else -> "NO_PROFILES_RECOVERED"
            }
        )
        meta.put("limitations", JSONArray(result.unsupportedNotes))
        out.put("_JuanApkDecodeMeta", meta)

        return out
    }
}
