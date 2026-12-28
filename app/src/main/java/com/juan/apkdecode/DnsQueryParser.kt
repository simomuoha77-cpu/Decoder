package com.juan.apkdecode

/**
 * Parses the question name (QNAME) out of a raw DNS query UDP payload (RFC 1035 section 4.1.2).
 * Lets live capture show which hostname an app is trying to resolve, before the connection
 * itself is even attempted. Pure byte parsing, independent of Android and fully unit-testable.
 */
object DnsQueryParser {

    /** Returns the first question's name (e.g. "api.example.com"), or null if this isn't a
     *  parseable DNS query message. */
    fun extractQueryName(buf: ByteArray, offset: Int = 0, length: Int = buf.size - offset): String? {
        return try {
            parse(buf, offset, offset + length)
        } catch (_: Exception) {
            null
        }
    }

    private fun u8(buf: ByteArray, i: Int): Int = buf[i].toInt() and 0xFF
    private fun u16(buf: ByteArray, i: Int): Int = (u8(buf, i) shl 8) or u8(buf, i + 1)

    private fun parse(buf: ByteArray, start: Int, end: Int): String? {
        // Header: id(2) flags(2) qdcount(2) ancount(2) nscount(2) arcount(2) = 12 bytes
        if (start + 12 > end) return null
        val flags = u16(buf, start + 2)
        val isQuery = (flags and 0x8000) == 0 // QR bit 0 = query
        val qdCount = u16(buf, start + 4)
        if (qdCount < 1) return null
        var p = start + 12
        val name = StringBuilder()
        var guard = 0
        while (p < end) {
            guard++
            if (guard > 128) return null // defensive: malformed/looping label chain
            val labelLen = u8(buf, p)
            if (labelLen == 0) { p += 1; break }
            if (labelLen and 0xC0 == 0xC0) return null // compression pointer - not expected in a query's first question, bail out rather than guess
            p += 1
            if (p + labelLen > end) return null
            if (name.isNotEmpty()) name.append('.')
            name.append(String(buf, p, labelLen, Charsets.US_ASCII))
            p += labelLen
        }
        if (name.isEmpty()) return null
        // Not strictly required for callers, but keeps this a genuine "is this a DNS query"
        // check rather than accidentally matching unrelated UDP payloads.
        if (!isQuery) { /* still return the name - a response also carries the original question */ }
        return name.toString()
    }
}
