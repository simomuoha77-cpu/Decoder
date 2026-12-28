package com.juan.apkdecode

/**
 * Extracts the SNI (Server Name Indication) hostname from a raw TLS ClientHello record.
 *
 * This reads only the plaintext handshake header that every TLS connection sends before
 * encryption begins (RFC 8446 / RFC 6066) - the real hostname a client is connecting to.
 * It never touches, decrypts, or attempts to decrypt anything past the ClientHello: no
 * certificate, no application data, no key material. It is pure byte parsing, independent
 * of Android, so it is fully unit-testable on the JVM.
 */
object TlsSniParser {

    /** Returns the SNI hostname, or null if this isn't a parseable TLS ClientHello, or it
     *  has no server_name extension (plain HTTP and SNI-less TLS both return null here -
     *  that is a real "not found", not a parsing failure, and callers must treat it as such
     *  rather than inventing a hostname). */
    fun extractSni(buf: ByteArray, offset: Int = 0, length: Int = buf.size - offset): String? {
        return try {
            parse(buf, offset, offset + length)
        } catch (_: Exception) {
            null
        }
    }

    private fun u8(buf: ByteArray, i: Int): Int = buf[i].toInt() and 0xFF
    private fun u16(buf: ByteArray, i: Int): Int = (u8(buf, i) shl 8) or u8(buf, i + 1)

    private fun parse(buf: ByteArray, start: Int, end: Int): String? {
        var p = start
        // TLS record header: contentType(1)=0x16 Handshake, version(2), length(2)
        if (p + 5 > end) return null
        if (u8(buf, p) != 0x16) return null
        val recordLen = u16(buf, p + 3)
        p += 5
        val recordEnd = minOf(p + recordLen, end)

        // Handshake header: msgType(1)=0x01 ClientHello, length(3)
        if (p + 4 > recordEnd) return null
        if (u8(buf, p) != 0x01) return null
        p += 4

        // ClientHello body: client_version(2) random(32) session_id_len(1)+session_id
        if (p + 2 + 32 + 1 > recordEnd) return null
        p += 2 + 32
        val sessionIdLen = u8(buf, p)
        p += 1 + sessionIdLen
        if (p > recordEnd) return null

        // cipher_suites_len(2) + cipher_suites
        if (p + 2 > recordEnd) return null
        val cipherSuitesLen = u16(buf, p)
        p += 2 + cipherSuitesLen
        if (p > recordEnd) return null

        // compression_methods_len(1) + compression_methods
        if (p + 1 > recordEnd) return null
        val compMethodsLen = u8(buf, p)
        p += 1 + compMethodsLen
        if (p > recordEnd) return null

        // No extensions present at all -> no SNI, not an error.
        if (p + 2 > recordEnd) return null
        val extensionsLen = u16(buf, p)
        p += 2
        val extEnd = minOf(p + extensionsLen, recordEnd)

        while (p + 4 <= extEnd) {
            val extType = u16(buf, p)
            val extLen = u16(buf, p + 2)
            p += 4
            if (p + extLen > extEnd) return null
            if (extType == 0x0000) { // server_name
                return parseServerNameExtension(buf, p, p + extLen)
            }
            p += extLen
        }
        return null
    }

    private fun parseServerNameExtension(buf: ByteArray, start: Int, end: Int): String? {
        var p = start
        if (p + 2 > end) return null
        val listLen = u16(buf, p)
        p += 2
        val listEnd = minOf(p + listLen, end)
        while (p + 3 <= listEnd) {
            val nameType = u8(buf, p)
            val nameLen = u16(buf, p + 1)
            p += 3
            if (p + nameLen > listEnd) return null
            if (nameType == 0) { // host_name
                return String(buf, p, nameLen, Charsets.US_ASCII)
            }
            p += nameLen
        }
        return null
    }
}
