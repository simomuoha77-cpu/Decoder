package com.juan.apkdecode

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class JsonExporterTest {
    private fun result(): AnalysisResult {
        val profile = RecoveredProfile(
            ProfileStatus.CONFIRMED,
            JSONObject("""{"Name":"Test node","ServerIPHost":"vpn.example.net","ServerProtocol":"VLESS","V2rayUUID":"11111111-1111-4111-8111-111111111111"}"""),
            emptyList(), null, "assets/profile.json"
        )
        val tweak = RecoveredTweak(
            JSONObject("""{"Name":"Test tweak","Payload":"Authorization: Bearer secret-token","SNI":"vpn.example.net"}"""),
            "assets/tweaks.json", TweakRecoveryStatus.COMPLETE, "VLESS"
        )
        return AnalysisResult(
            apkName = "fixture.apk", apkSizeBytes = 1024, packageName = "test.fixture",
            versionName = "1.0", versionCode = 1, entryCount = 1, dexCount = 1,
            bytesScanned = 1024, entriesFailed = emptyList(), entriesSkippedOversize = 0,
            oversizeEntryDetails = emptyList(), wasCancelled = false,
            confirmed = listOf(profile), partial = emptyList(), tweaks = listOf(tweak),
            rootWrapper = null, remoteConfigRefs = listOf(RemoteConfigReference(
                "https://api.example.net/config?token=private123&mode=full", "remote config API"
            )), dbResults = emptyList(), candidateHosts = emptyList(), candidateIps = emptyList(),
            candidatePorts = emptyList(), protocolLabels = emptyList(), nativeTunnelEngines = emptyList(),
            nativeLibraries = emptyList(), dexAnalyses = emptyList(), jniCorrelations = emptyList(),
            unsupportedNotes = emptyList(), configurationEvidence = emptyList(), decodeStages = emptyList()
        )
    }

    @Test fun defaultExportRedactsProfileCredentialsTweakPayloadAndRemoteTokens() {
        val json = JsonExporter.build(result(), includeSensitiveValues = false)
        assertEquals("[VALUE HIDDEN]", json.getJSONArray("Servers").getJSONObject(0).getString("V2rayUUID"))
        assertEquals("[VALUE HIDDEN]", json.getJSONArray("Tweaks").getJSONObject(0).getString("Payload"))
        val remote = json.getJSONObject("_JuanApkDecodeMeta").getJSONArray("remoteConfigurationReferences")
            .getJSONObject(0).getString("reference")
        assertFalse(remote.contains("private123"))
        assertEquals("https://api.example.net/config?token=[VALUE HIDDEN]&mode=full", remote)
    }

    @Test fun explicitCredentialExportKeepsOriginalValues() {
        val json = JsonExporter.build(result(), includeSensitiveValues = true)
        assertEquals("11111111-1111-4111-8111-111111111111", json.getJSONArray("Servers").getJSONObject(0).getString("V2rayUUID"))
        assertEquals("Authorization: Bearer secret-token", json.getJSONArray("Tweaks").getJSONObject(0).getString("Payload"))
    }
}
