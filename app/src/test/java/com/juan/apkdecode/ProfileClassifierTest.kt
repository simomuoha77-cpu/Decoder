package com.juan.apkdecode

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * These tests exercise the schema-matching logic directly against org.json objects, independent
 * of Android. They need the real org.json implementation on the unit test classpath (see the
 * app module's testImplementation("org.json:json:...") dependency) rather than the "Stub!"
 * classes that ship inside android.jar.
 */
class ProfileClassifierTest {

    private val confirmedJson = """
        {
            "Name": "SINGAPORE CF",
            "Flag": "SG",
            "ServerIPHost": "d3p01qnwfbh9lw.cloudfront.net",
            "ServerType": "Cloudfront",
            "ServerProtocol": "OVPN",
            "OpenVPNTCPPort": "1194",
            "OpenVPNUdpPort": "53",
            "SSH_Port": "22",
            "SSLPort": "443",
            "isdefUser": false,
            "OVPNUser": "VIP57786",
            "OVPNPass": "4114704",
            "UDP_obfs": "kobe",
            "UDP_user": "TYdec16:TYdec25",
            "Default_cert": false,
            "CustomCertificate": "",
            "SlowDNSHost": "",
            "SlowDNSKey": "abc123",
            "V2rayProtocol": "VLESS",
            "V2rayUUID": "4edb475c-1671-4817-9b22-528526d2bcb4",
            "V2rayPath": "/vless",
            "V2rayProto": "VLESS",
            "H2pass": "yHjuq8NMR0mPLzMwldR",
            "ServerInfo": "VIP Server"
        }
    """.trimIndent()

    private val partialJson = """
        { "Name": "Incomplete Node", "ServerIPHost": "", "SlowDNSHost": "dns.example.com" }
    """.trimIndent()

    private val unrelatedJson = """
        { "name": "some other object", "host": "example.com", "port": 8080 }
    """.trimIndent()

    @Test
    fun `classifies a complete server object as confirmed`() {
        val obj = JSONObject(confirmedJson)
        val profile = ProfileClassifier.classify(obj, "test")
        assertNotNull(profile)
        assertEquals(ProfileStatus.CONFIRMED, profile!!.status)
        assertEquals("d3p01qnwfbh9lw.cloudfront.net", profile.fields.getString("ServerIPHost"))
        // Original field names/values must be preserved exactly, including credential values.
        assertEquals("VIP57786", profile.fields.getString("OVPNUser"))
    }

    @Test
    fun `classifies an object missing its host as partial, not confirmed`() {
        val obj = JSONObject(partialJson)
        val profile = ProfileClassifier.classify(obj, "test")
        assertNotNull(profile)
        assertEquals(ProfileStatus.PARTIAL, profile!!.status)
        assertTrue(profile.missingFields.isNotEmpty())
    }

    @Test
    fun `does not classify an unrelated object with generic field names as a profile`() {
        val obj = JSONObject(unrelatedJson)
        assertNull(ProfileClassifier.classify(obj, "test"))
    }

    @Test
    fun `walk recovers a server list nested inside a root wrapper object`() {
        val wrapperJson = """{ "Version": "1.10", "Servers": [ $confirmedJson, $partialJson ] }"""
        val root = JSONObject(wrapperJson)
        val found = LinkedHashMap<String, RecoveredProfile>()
        ProfileClassifier.walk(root, "wrapper", found)
        val confirmedCount = found.values.count { it.status == ProfileStatus.CONFIRMED }
        val partialCount = found.values.count { it.status == ProfileStatus.PARTIAL }
        assertEquals(1, confirmedCount)
        assertEquals(1, partialCount)
    }

    @Test
    fun `findRootWrapper recognises a document with a Servers array`() {
        val wrapperJson = """{ "Version": "1.10", "Servers": [ $confirmedJson ] }"""
        assertNotNull(ProfileClassifier.findRootWrapper(wrapperJson))
        assertNull(ProfileClassifier.findRootWrapper("""{ "no_servers_here": true }"""))
    }

    @Test
    fun `findRootWrapper recovers JSON after a text export banner`() {
        val wrapped = """MM TUNNEL RESULT\nVersion 1.10\n$wrapperJsonForTest"""
        val found = ProfileClassifier.findRootWrapper(wrapped)
        assertNotNull(found)
        assertEquals("1.10", found!!.getString("Version"))
        assertEquals(1, found.getJSONArray("Servers").length())
    }

    @Test
    fun `redaction recursively hides nested credentials and certificate fields`() {
        val obj = JSONObject("""{"Config":{"cert":"secret-cert","mode":"client"},"Networks":[{"password":"secret-pass","name":"wifi"}]}""")
        val redacted = ProfileClassifier.redacted(obj)
        assertEquals("[VALUE HIDDEN]", redacted.getJSONObject("Config").getString("cert"))
        assertEquals("[VALUE HIDDEN]", redacted.getJSONArray("Networks").getJSONObject(0).getString("password"))
        assertEquals("wifi", redacted.getJSONArray("Networks").getJSONObject(0).getString("name"))
    }


    @Test
    fun `blank protocol and invalid port do not confirm a profile`() {
        val obj = JSONObject(confirmedJson)
            .put("ServerProtocol", "")
            .put("OpenVPNTCPPort", "70000")
            .put("OpenVPNUdpPort", "0")
            .put("SSH_Port", "not-a-port")
            .put("SSLPort", "")
        val result = ProfileClassifier.classify(obj, "fixture")
        assertNotNull(result)
        assertEquals(ProfileStatus.PARTIAL, result!!.status)
        assertTrue(result.missingFields.any { it.contains("valid port") })
    }


    @Test
    fun `valid port without any protocol does not confirm a profile`() {
        val obj = JSONObject(confirmedJson)
            .put("ServerProtocol", "")
            .put("V2rayProtocol", "")
            .put("V2rayProto", "")
            .put("TunnelType", "")
        val result = ProfileClassifier.classify(obj, "fixture")
        assertNotNull(result)
        assertEquals(ProfileStatus.PARTIAL, result!!.status)
        assertTrue(result.missingFields.any { it.contains("protocol") })
    }

    @Test
    fun `vless profile without a valid uuid remains partial`() {
        val obj = JSONObject(confirmedJson).put("V2rayUUID", "not-a-uuid")
        val result = ProfileClassifier.classify(obj, "fixture")
        assertNotNull(result)
        assertEquals(ProfileStatus.PARTIAL, result!!.status)
        assertTrue(result.missingFields.contains("VLESS/VMess UUID"))
    }

    @Test
    fun `trojan profile without a password remains partial`() {
        val obj = JSONObject("""{"Name":"Trojan node","ServerIPHost":"node.example-vpn.net","ServerProtocol":"TROJAN","ServerPort":443}""")
        val result = ProfileClassifier.classify(obj, "fixture")
        assertNotNull(result)
        assertEquals(ProfileStatus.PARTIAL, result!!.status)
        assertTrue(result.missingFields.contains("Trojan password"))
    }

    @Test
    fun `v2ray address alias is accepted as the source host field`() {
        val obj = JSONObject("""{"Name":"VLESS node","V2rayAddress":"node.example-vpn.net","V2rayProtocol":"VLESS","V2rayUUID":"a0f6d62b-1234-4567-8910-123456789abc"}""")
        val result = ProfileClassifier.classify(obj, "fixture")
        assertNotNull(result)
        assertEquals(ProfileStatus.CONFIRMED, result!!.status)
    }

    private val wrapperJsonForTest = """{"Version":"1.10","Servers":[$confirmedJson]}"""

    @Test
    fun `redacted hides credential-like values but keeps structural fields`() {
        val obj = JSONObject(confirmedJson)
        val redacted = ProfileClassifier.redacted(obj)
        assertEquals("[VALUE HIDDEN]", redacted.getString("OVPNPass"))
        assertEquals("[VALUE HIDDEN]", redacted.getString("V2rayUUID"))
        assertEquals("d3p01qnwfbh9lw.cloudfront.net", redacted.getString("ServerIPHost"))
        assertEquals("SINGAPORE CF", redacted.getString("Name"))
    }

    @Test
    fun `a placeholder host like 0_0_0_0 is never classified as CONFIRMED`() {
        val obj = JSONObject(confirmedJson).put("ServerIPHost", "0.0.0.0")
        val result = ProfileClassifier.classify(obj, "fixture")
        assertNotNull(result)
        assertEquals(ProfileStatus.PARTIAL, result!!.status)
        assertTrue(result.reason!!.contains("placeholder"))
    }

    @Test
    fun `other common placeholder hosts are also rejected as CONFIRMED`() {
        for (host in listOf("127.0.0.1", "127.0.0.1:443", "0.0.0.0:1194", "localhost", "localhost:443", "example.com", "yourserver.com", "[host]")) {
            val obj = JSONObject(confirmedJson).put("ServerIPHost", host)
            val result = ProfileClassifier.classify(obj, "fixture")
            assertNotNull("expected a profile object for host=$host", result)
            assertEquals("host=$host should not be CONFIRMED", ProfileStatus.PARTIAL, result!!.status)
        }
    }
}
