package com.juan.apkdecode

import org.junit.Assert.*
import org.junit.Test

class ProfileUriEngineTest {
    @Test fun parsesVlessAndTrojanLinks() {
        val result = ProfileUriEngine.parseText(
            "vless://123e4567-e89b-12d3-a456-426614174000@example.com:443?type=ws&security=tls&sni=cdn.example.com#MyVless\n" +
            "trojan://secret@example.org:443?sni=site.example.org#MyTrojan", "fixture.txt")
        assertEquals(2, result.size)
        assertTrue(result.any { it.fields.optString("ServerProtocol") == "vless" && it.fields.optString("V2rayUUID").startsWith("123e") })
        assertTrue(result.any { it.fields.optString("ServerProtocol") == "trojan" && it.fields.optString("Password") == "secret" })
    }

    @Test fun parsesOpenVpnRemoteAndWireguardEndpoint() {
        val ovpn = "client\ndev tun\nproto udp\nremote vpn.example.net 1194\n"
        val wg = "[Interface]\nPrivateKey = local-key\n[Peer]\nPublicKey = server-key\nEndpoint = wg.example.net:51820\nAllowedIPs = 0.0.0.0/0\n"
        val result = ProfileUriEngine.parseText(ovpn + "\n" + wg, "fixture.conf")
        assertTrue(result.any { it.fields.optString("ServerProtocol") == "openvpn-udp" })
        assertTrue(result.any { it.fields.optString("ServerProtocol") == "wireguard" })
    }

    @Test fun doesNotSynthesizeProfilesFromOrdinaryHttpUrls() {
        // These are exactly the kind of strings a real APK is full of: an XML namespace, an ad
        // SDK's CDN link, a privacy-policy page. None of them is a VPN server.
        val text = "http://schemas.android.com/apk/res/android\n" +
            "https://cdn-store-icons-akamai-prd.unityads.unity3d.com/store-icons/x.png\n" +
            "https://config.ads.vungle.com/\n" +
            "http://www.aeda.ae/eng/aepolicy.php\n"
        val result = ProfileUriEngine.parseText(text, "fixture.txt")
        assertTrue("ordinary http(s) URLs must not become server profiles", result.isEmpty())
    }

    @Test fun realVpnShareLinksAreStillRecognizedWithoutHttpScheme() {
        val result = ProfileUriEngine.parseText(
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@shadow.example.net:8443#MyShadowsocks", "fixture.txt")
        assertEquals(1, result.size)
        assertEquals("ss", result[0].fields.optString("ServerProtocol"))
    }

    @Test fun placeholderHostNeverConfirmed() {
        val ovpnPlaceholder = "client\ndev tun\nproto udp\nremote 0.0.0.0 1194\n"
        val result = ProfileUriEngine.parseText(ovpnPlaceholder, "fixture.ovpn")
        assertEquals(1, result.size)
        assertEquals(ProfileStatus.PARTIAL, result[0].status)
        assertTrue(result[0].reason!!.contains("placeholder"))
    }

    @Test fun hostWithNonAsciiScriptGarbageIsRejectedAsNoise() {
        // A real DEX string pool holds 50,000+ unrelated strings; a short scheme prefix like
        // "ss://" or "wg://" can coincidentally appear inside one of them (obfuscated code,
        // base64 data, etc.) and still parse as a syntactically valid URI. When the resulting
        // "host" is script-mixed garbage rather than an ordinary hostname or IP, it is not a
        // real server address and must not be reported as one, confirmed or partial.
        val garbageHost = "wg://\u03e7\u041b.invalid:51820#test"
        assertTrue(ProfileUriEngine.parseText(garbageHost, "fixture.txt").isEmpty())
    }

    @Test fun plausibleHostsAreStillAccepted() {
        assertTrue(HostPlausibility.isPlausibleHost("vpn.example.net"))
        assertTrue(HostPlausibility.isPlausibleHost("203.0.113.5"))
        assertTrue(HostPlausibility.isPlausibleHost("2001:db8::1"))
        assertFalse(HostPlausibility.isPlausibleHost("999.1.1.1"))
        assertFalse(HostPlausibility.isPlausibleHost(""))
        assertFalse(HostPlausibility.isPlausibleHost("h\u0001st"))
    }

    @Test fun shortSchemeMatchWithPlausibleHostButGarbledFragmentIsStillRejected() {
        // Reproduces a real scan result: the host half of a coincidental "ss://"/"wg://" match
        // inside an unrelated DEX string looked like an ordinary token, but the URI fragment
        // (used as the profile's Name) decoded to two-character, mixed-script garbage —
        // Greek psi followed by Cyrillic El, which is not any real name. Must not be reported.
        val raw = "ss://aGVsbG8=@fjweklqweklq:8080#\u03e8\u041b"
        assertTrue(ProfileUriEngine.parseText(raw, "fixture.txt").isEmpty())
    }

    @Test fun isPlausibleNameAcceptsOrdinaryAndSingleScriptNames() {
        assertTrue(HostPlausibility.isPlausibleName("Kenya Safaricom Unlimited"))
        assertTrue(HostPlausibility.isPlausibleName("US1"))
        assertTrue(HostPlausibility.isPlausibleName("日本サーバー")) // single script (Japanese), real name
        assertFalse(HostPlausibility.isPlausibleName("")) // blank is never a plausible name
        assertFalse(HostPlausibility.isPlausibleName("\u03e8\u041b")) // Greek + Cyrillic mixed, 2 chars
        assertFalse(HostPlausibility.isPlausibleName("na\u0001me")) // control character
    }
}
