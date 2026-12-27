package com.juan.apkdecode

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsQueryParserTest {

    private fun buildDnsQuery(name: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0x12); out.write(0x34)       // id
        out.write(0x01); out.write(0x00)       // flags: standard query, QR=0
        out.write(0x00); out.write(0x01)       // qdcount = 1
        out.write(0x00); out.write(0x00)       // ancount
        out.write(0x00); out.write(0x00)       // nscount
        out.write(0x00); out.write(0x00)       // arcount
        for (label in name.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)                        // root label
        out.write(0x00); out.write(0x01)       // QTYPE = A
        out.write(0x00); out.write(0x01)       // QCLASS = IN
        return out.toByteArray()
    }

    @Test
    fun `extracts a straightforward query name`() {
        val packet = buildDnsQuery("api.example-real-host.net")
        assertEquals("api.example-real-host.net", DnsQueryParser.extractQueryName(packet))
    }

    @Test
    fun `returns null for a truncated header`() {
        assertNull(DnsQueryParser.extractQueryName(byteArrayOf(0x12, 0x34, 0x01, 0x00)))
    }

    @Test
    fun `returns null for non-DNS data rather than throwing`() {
        assertNull(DnsQueryParser.extractQueryName("not a dns packet at all, just text".toByteArray()))
    }
}
