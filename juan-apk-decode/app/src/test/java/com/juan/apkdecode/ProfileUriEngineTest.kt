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
}
