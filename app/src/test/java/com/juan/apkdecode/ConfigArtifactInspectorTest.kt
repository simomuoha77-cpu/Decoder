package com.juan.apkdecode

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.Base64

class ConfigArtifactInspectorTest {
    @Test fun identifiesVlessJsonTemplateRatherThanCallingItAProfile() {
        val json = """{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"%s","port":%s,"users":[{"id":"%s"}]}]}}]}"""
        val finding = ConfigArtifactInspector.inspect("assets/custom1.json", json.toByteArray())
        assertNotNull(finding)
        assertEquals("CONFIGURATION TEMPLATE", finding?.kind)
    }

    @Test fun identifiesLargeOpaqueBase64Payload() {
        val bytes = ByteArray(4096)
        java.util.Random(7L).nextBytes(bytes)
        val payload = Base64.getEncoder().encodeToString(bytes)
        val finding = ConfigArtifactInspector.inspect("assets/configfile.json", payload.toByteArray())
        assertNotNull(finding)
        assertEquals("OPAQUE HIGH-ENTROPY PAYLOAD", finding?.kind)
    }

    @Test fun flagsOpenVpnUnspecifiedRemote() {
        val ovpn = "client\nproto tcp\nremote 0.0.0.0 1194\n"
        val finding = ConfigArtifactInspector.inspect("res/raw/config.ovpn", ovpn.toByteArray())
        assertNotNull(finding)
        assertEquals("OPENVPN PLACEHOLDER", finding?.kind)
    }


    @Test fun recognisesNestedArchiveConfigTemplates() {
        val json = """{"server":"%s","port":%d,"uuid":"%s"}"""
        val finding = ConfigArtifactInspector.inspect("bundle.apk!/assets/custom2.json", json.toByteArray())
        assertNotNull(finding)
        assertEquals("CONFIGURATION TEMPLATE", finding?.kind)
    }

    @Test fun handlesUrlSafeBase64WithoutPlatformApi26() {
        val bytes = ByteArray(4096)
        java.util.Random(11L).nextBytes(bytes)
        val urlSafe = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        val finding = ConfigArtifactInspector.inspect("assets/configfile.json", urlSafe.toByteArray())
        assertNotNull(finding)
        assertEquals("OPAQUE HIGH-ENTROPY PAYLOAD", finding?.kind)
    }

    @Test fun ignoresUnrelatedAssets() {
        assertNull(ConfigArtifactInspector.inspect("assets/readme.txt", "hello world".toByteArray()))
    }
}
