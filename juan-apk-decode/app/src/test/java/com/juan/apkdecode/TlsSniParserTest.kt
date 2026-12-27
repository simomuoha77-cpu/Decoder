package com.juan.apkdecode

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class TlsSniParserTest {

    /** Hand-builds a real, structurally valid TLS 1.2 ClientHello record carrying a single
     *  server_name extension, the same way DexEngineTest hand-builds a synthetic DEX buffer -
     *  so the parser is checked against bytes built independently of the parser's own logic. */
    private fun buildClientHello(sni: String?): ByteArray {
        val body = ByteArrayOutputStream()
        body.write(byteArrayOf(0x03, 0x03)) // client_version: TLS 1.2
        body.write(ByteArray(32) { 0x11 })  // random
        body.write(0x00)                    // session_id_len = 0

        val cipherSuites = byteArrayOf(0x00, 0x2f, 0x00, 0x35) // two cipher suites
        body.write(cipherSuites.size shr 8); body.write(cipherSuites.size and 0xFF)
        body.write(cipherSuites)

        body.write(0x01); body.write(0x00)  // compression_methods_len=1, method=null

        val extensions = ByteArrayOutputStream()
        if (sni != null) {
            val nameBytes = sni.toByteArray(Charsets.US_ASCII)
            val serverNameList = ByteArrayOutputStream()
            serverNameList.write(0x00) // name_type = host_name
            serverNameList.write(nameBytes.size shr 8); serverNameList.write(nameBytes.size and 0xFF)
            serverNameList.write(nameBytes)
            val listBytes = serverNameList.toByteArray()

            extensions.write(0x00); extensions.write(0x00) // ext type = server_name
            val extBodyLen = 2 + listBytes.size
            extensions.write(extBodyLen shr 8); extensions.write(extBodyLen and 0xFF)
            extensions.write(listBytes.size shr 8); extensions.write(listBytes.size and 0xFF)
            extensions.write(listBytes)
        } else {
            // A harmless, unrelated extension (e.g. supported_versions) so parsing has
            // something to walk through but no SNI to find.
            extensions.write(0x00); extensions.write(0x2b)
            extensions.write(0x00); extensions.write(0x01)
            extensions.write(0x04)
        }
        val extBytes = extensions.toByteArray()
        body.write(extBytes.size shr 8); body.write(extBytes.size and 0xFF)
        body.write(extBytes)

        val bodyBytes = body.toByteArray()
        val handshake = ByteArrayOutputStream()
        handshake.write(0x01) // ClientHello
        handshake.write(bodyBytes.size shr 16)
        handshake.write((bodyBytes.size shr 8) and 0xFF)
        handshake.write(bodyBytes.size and 0xFF)
        handshake.write(bodyBytes)
        val handshakeBytes = handshake.toByteArray()

        val record = ByteArrayOutputStream()
        record.write(0x16) // Handshake content type
        record.write(0x03); record.write(0x01) // record version
        record.write(handshakeBytes.size shr 8); record.write(handshakeBytes.size and 0xFF)
        record.write(handshakeBytes)
        return record.toByteArray()
    }

    @Test
    fun `extracts the SNI hostname from a well-formed ClientHello`() {
        val packet = buildClientHello("vpn.example-real-host.net")
        assertEquals("vpn.example-real-host.net", TlsSniParser.extractSni(packet))
    }

    @Test
    fun `returns null (not an error) when there is no server_name extension`() {
        val packet = buildClientHello(null)
        assertNull(TlsSniParser.extractSni(packet))
    }

    @Test
    fun `returns null for data that is not a TLS handshake record at all`() {
        assertNull(TlsSniParser.extractSni("GET / HTTP/1.1\r\n".toByteArray()))
    }

    @Test
    fun `returns null rather than throwing on a truncated buffer`() {
        val packet = buildClientHello("vpn.example-real-host.net")
        assertNull(TlsSniParser.extractSni(packet.copyOf(10)))
    }

    @Test
    fun `respects an offset and length into a larger buffer`() {
        val packet = buildClientHello("inner.example-real-host.org")
        val padded = ByteArray(5) { 0x00 } + packet + ByteArray(5) { 0x00 }
        assertEquals("inner.example-real-host.org", TlsSniParser.extractSni(padded, 5, packet.size))
    }
}
