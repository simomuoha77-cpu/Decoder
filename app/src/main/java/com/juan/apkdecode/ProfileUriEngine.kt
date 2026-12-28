package com.juan.apkdecode

import android.util.Base64
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.util.Locale

/**
 * Parses user-supplied or statically recovered VPN share links/config text.
 * It does not connect to endpoints, request app credentials, or decrypt protected app data.
 */
object ProfileUriEngine {
    // "http"/"https" are deliberately excluded here: a bare http(s) link is overwhelmingly an
    // ad SDK endpoint, a privacy-policy page, an XML namespace or some other ordinary URL, not
    // a VPN server. Only genuine VPN/proxy share-link schemes are treated as profile sources;
    // generic HTTP(S) URLs are still surfaced separately as remote-config references, never as
    // a "server profile" fabricated from an unrelated web link.
    private val linkRegex = Regex("(?i)(?:vmess|vless|trojan|ss|ssr|hysteria|hysteria2|hy2|tuic|wireguard|wg|socks)://[^\\s\\\"'<>]+")
    private val supported = setOf("vmess","vless","trojan","ss","ssr","hysteria","hysteria2","hy2","tuic","socks")

    fun parseText(text: String, source: String): List<RecoveredProfile> {
        val found = LinkedHashMap<String, RecoveredProfile>()
        val candidates = LinkedHashSet<String>()
        linkRegex.findAll(text).forEach { candidates.add(it.value.trimEnd(',', ';', ')', ']', '}')) }
        candidates.forEach { raw ->
            parseLink(raw, source)?.let { p ->
                val key = p.fields.optString("URI", raw)
                found[key] = p
            }
        }
        parseOpenVpn(text, source)?.let { p -> val k = p.fields.optString("URI"); if (!found.containsKey(k)) found[k] = p }
        parseWireGuard(text, source)?.let { p -> val k = p.fields.optString("URI"); if (!found.containsKey(k)) found[k] = p }
        return found.values.toList()
    }

    private fun parseLink(raw: String, source: String): RecoveredProfile? {
        val scheme = raw.substringBefore("://").lowercase(Locale.US)
        if (scheme !in supported && scheme != "wg" && scheme != "wireguard") return null
        if (scheme == "vmess") {
            val token = raw.substringAfter("://").substringBefore('#').substringBefore('?')
            val decoded = decodeBase64(token) ?: return null
            val j = try { JSONObject(decoded) } catch (_: Exception) { return null }
            val host = j.optString("add", "")
            val port = j.optString("port", "")
            if (host.isBlank()) return null
            val name = j.optString("ps", "").ifBlank { "VMess $host" }
            val f = JSONObject()
                .put("Name", name).put("ServerIPHost", host).put("ServerProtocol", "vmess").put("ServerPort", port)
                .put("TunnelType", "V2ray").put("V2rayProtocol", "vmess")
                .put("V2rayAddress", host).put("V2rayPort", port)
                .put("V2rayUUID", j.optString("id", ""))
                .put("V2rayNetwork", j.optString("net", ""))
                .put("V2rayHost", j.optString("host", ""))
                .put("V2rayPath", j.optString("path", ""))
                .put("URI", raw)
            if (j.has("tls")) f.put("V2raySNI", j.optString("sni", j.optString("host", "")))
            return classify(f, source)
        }
        val uri = try { URI(raw) } catch (_: Exception) { return null }
        val host = uri.host ?: uri.rawAuthority?.substringAfter('@')?.substringBefore(':') ?: return null
        if (host.isBlank()) return null
        val port = uri.port.takeIf { it > 0 }?.toString() ?: ""
        val userInfo = uri.rawUserInfo?.let { decode(it) } ?: ""
        val fragment = uri.rawFragment?.let { decode(it) }?.take(120).orEmpty()
        val query = parseQuery(uri.rawQuery ?: "")
        val name = fragment.ifBlank { "${scheme.uppercase(Locale.US)} $host" }
        val f = JSONObject()
            .put("Name", name).put("ServerIPHost", host)
            .put("ServerProtocol", scheme).put("TunnelType", scheme.uppercase(Locale.US))
            .put("ServerPort", port).put("URI", raw)
        if (userInfo.isNotBlank()) {
            val user = userInfo.substringBefore(':')
            val pass = userInfo.substringAfter(':', "")
            if (scheme == "vless" || scheme == "vmess") {
                f.put("V2rayUUID", user)
                f.put("V2rayProtocol", scheme)
            } else if (scheme == "trojan" || scheme == "hysteria" || scheme == "hysteria2" || scheme == "hy2") {
                f.put("Password", userInfo)
            } else {
                if (user.isNotBlank()) f.put("Username", user)
                if (pass.isNotBlank()) f.put("Password", pass)
            }
        }
        query["sni"]?.let { f.put("SNI", it); f.put("V2raySNI", it) }
        query["security"]?.let { f.put("Security", it) }
        query["type"]?.let { f.put("V2rayNetwork", it) }
        query["host"]?.let { f.put("V2rayHost", it) }
        query["path"]?.let { f.put("V2rayPath", it) }
        query["uuid"]?.let { f.put("V2rayUUID", it) }
        query["obfs"]?.let { f.put("Obfs", it) }
        query["password"]?.let { f.put("Password", it) }
        return classify(f, source)
    }

    private fun parseOpenVpn(text: String, source: String): RecoveredProfile? {
        if (!text.contains("<openvpn", true) && !Regex("(?im)^\\s*remote\\s+").containsMatchIn(text)) return null
        val remote = Regex("(?im)^\\s*remote\\s+(\\S+)\\s*(\\d+)?").find(text) ?: return null
        val host = remote.groupValues[1]
        val port = remote.groupValues.getOrNull(2).orEmpty()
        val proto = Regex("(?im)^\\s*proto\\s+(\\S+)").find(text)?.groupValues?.get(1) ?: "udp"
        val name = Regex("(?im)^\\s*#?\\s*\\[?\\s*([\\w .-]{2,60})\\s*]?\\s*$").find(text)?.groupValues?.get(1) ?: "OpenVPN $host"
        val f = JSONObject().put("Name", name).put("ServerIPHost", host)
            .put("ServerProtocol", "openvpn-$proto").put("TunnelType", "OpenVPN")
            .put("ServerPort", port).put("URI", "inline:$source")
        Regex("(?s)<ca>(.*?)</ca>").find(text)?.groupValues?.get(1)?.let { f.put("Default_cert", it.trim()) }
        return classify(f, source)
    }

    private fun parseWireGuard(text: String, source: String): RecoveredProfile? {
        if (!text.contains("[Interface]") || !text.contains("[Peer]")) return null
        val endpoint = Regex("(?im)^\\s*Endpoint\\s*=\\s*([^\\s#]+)").find(text)?.groupValues?.get(1) ?: return null
        val host = endpoint.substringBeforeLast(':', endpoint).removePrefix("[").removeSuffix("]")
        val port = endpoint.substringAfterLast(':', "").toIntOrNull()?.toString() ?: ""
        val f = JSONObject().put("Name", "WireGuard $host").put("ServerIPHost", host)
            .put("ServerProtocol", "wireguard").put("TunnelType", "WireGuard")
            .put("ServerPort", port).put("URI", "inline:$source#wireguard")
        Regex("(?im)^\\s*PublicKey\\s*=\\s*(.+)$").find(text)?.groupValues?.get(1)?.trim()?.let { f.put("PublicKey", it) }
        Regex("(?im)^\\s*AllowedIPs\\s*=\\s*(.+)$").find(text)?.groupValues?.get(1)?.trim()?.let { f.put("AllowedIPs", it) }
        return classify(f, source)
    }

    private fun classify(fields: JSONObject, source: String): RecoveredProfile? {
        val host = fields.optString("ServerIPHost", "")
        val protocol = fields.optString("ServerProtocol", "")
        val port = fields.optString("ServerPort", "")
        if (host.isBlank() || protocol.isBlank()) return null
        // A share-link scheme is short enough to coincidentally match inside an unrelated DEX
        // string; reject it here rather than report a host that was never really a server
        // address (see HostPlausibility doc comment).
        if (!HostPlausibility.isPlausibleHost(host)) return null
        // The host half of a false match can still look fine even when the whole thing is noise
        // (e.g. it decoded to something letters-and-digits-only); the fragment/name half is
        // where script-mixed garbage from a coincidental match usually shows up instead.
        val nameCheck = fields.optString("Name", "")
        if (nameCheck.isNotBlank() && !HostPlausibility.isPlausibleName(nameCheck)) return null
        val missing = mutableListOf<String>()
        if (port.isBlank()) missing.add("ServerPort")
        if (PlaceholderValues.isPlaceholderHost(host)) missing.add("ServerIPHost (placeholder value: $host)")
        val status = if (missing.isEmpty()) ProfileStatus.CONFIRMED else ProfileStatus.PARTIAL
        return RecoveredProfile(status, fields, missing,
            if (missing.isEmpty()) null else "Missing: ${missing.joinToString()}", source)
    }

    private fun parseQuery(raw: String): Map<String,String> = raw.split('&').mapNotNull {
        if (it.isBlank()) null else {
            val k = decode(it.substringBefore('=')).lowercase(Locale.US)
            val v = decode(it.substringAfter('=', ""))
            k to v
        }
    }.toMap()

    private fun decode(s: String): String = try { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") } catch (_: Exception) { s }
    private fun decodeBase64(s: String): String? {
        val normalized = s.replace('-', '+').replace('_', '/')
        val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
        return try { String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8) } catch (_: Exception) { null }
    }
}
