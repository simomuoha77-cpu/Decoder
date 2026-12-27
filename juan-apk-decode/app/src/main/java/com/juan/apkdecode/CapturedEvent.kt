package com.juan.apkdecode

import org.json.JSONObject

/**
 * One observed connection attempt from the captured app: a real destination this app actually
 * tried to reach while live capture was running. This is runtime-observed network data, never
 * statically recovered from the APK - it must always be reported and exported as its own
 * distinct category, never merged into or confused with CONFIRMED/PARTIAL static profiles.
 */
data class CapturedEvent(
    val transport: String,        // "TCP" or "UDP"
    val destIp: String,
    val destPort: Int,
    val sni: String? = null,      // TLS server_name, when a ClientHello was captured (TCP only)
    val dnsQueryName: String? = null, // hostname being resolved, when this was a DNS query (UDP/53)
    val payloadPreview: String? = null, // real plaintext payload bytes - the actual tweak content
    val note: String? = null,     // e.g. "handshake not completed - destination only"
    val timestampMs: Long = System.currentTimeMillis()
) {
    fun toJson(): JSONObject {
        val o = JSONObject()
        o.put("transport", transport)
        o.put("destIp", destIp)
        o.put("destPort", destPort)
        if (sni != null) o.put("tlsServerName", sni)
        if (dnsQueryName != null) o.put("dnsQueryName", dnsQueryName)
        if (payloadPreview != null) o.put("rawPayloadPreview", payloadPreview)
        if (note != null) o.put("note", note)
        o.put("timestampMs", timestampMs)
        return o
    }

    fun describe(): String {
        val sb = StringBuilder()
        sb.append("$transport $destIp:$destPort")
        if (sni != null) sb.append("  [TLS SNI: $sni]")
        if (dnsQueryName != null) sb.append("  [DNS query: $dnsQueryName]")
        if (note != null) sb.append("  ($note)")
        if (payloadPreview != null) sb.append("\n    RAW PAYLOAD (this is the tweak, verbatim): ").append(payloadPreview)
        return sb.toString()
    }
}
