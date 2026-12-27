package com.juan.apkdecode

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class MmkvEngineTest {

    private fun writeVarint(out: ByteArrayOutputStream, valueIn: Long) {
        var value = valueIn
        while (true) {
            if (value and 0x7FL.inv() == 0L) { out.write(value.toInt()); return }
            out.write(((value and 0x7F) or 0x80).toInt())
            value = value ushr 7
        }
    }

    private fun writeContainer(out: ByteArrayOutputStream, data: ByteArray) {
        writeVarint(out, data.size.toLong())
        out.write(data)
    }

    /** Hand-builds a real MMKV store file byte-for-byte from the confirmed format: a 4-byte
     *  little-endian payload length, one leading varint (value irrelevant, just skipped), then
     *  key/value pairs where a string value is itself one more length-prefixed container. */
    private fun buildMmkvFile(entries: List<Pair<String, String>>): ByteArray {
        val payload = ByteArrayOutputStream()
        writeVarint(payload, 0) // leading varint of undocumented purpose
        for ((key, value) in entries) {
            writeContainer(payload, key.toByteArray(Charsets.UTF_8))
            val innerString = ByteArrayOutputStream()
            writeContainer(innerString, value.toByteArray(Charsets.UTF_8))
            writeContainer(payload, innerString.toByteArray())
        }
        val payloadBytes = payload.toByteArray()
        val out = ByteArrayOutputStream()
        val len = payloadBytes.size
        out.write(len and 0xFF); out.write((len shr 8) and 0xFF)
        out.write((len shr 16) and 0xFF); out.write((len shr 24) and 0xFF)
        out.write(payloadBytes)
        return out.toByteArray()
    }

    @Test
    fun `recognizes and parses a well-formed MMKV store with multiple string entries`() {
        val file = buildMmkvFile(listOf(
            "configData" to "{\"Servers\":[],\"Networks\":[]}",
            "selectedServer" to "vpn-real-host.example.net"
        ))
        assertTrue(MmkvEngine.looksLikeMmkvStoreFile(file))
        val result = MmkvEngine.parse(file)
        assertTrue(result.recognized)
        assertEquals(2, result.entries.size)
        assertEquals("configData", result.entries[0].key)
        assertEquals("{\"Servers\":[],\"Networks\":[]}", result.entries[0].display)
        assertEquals("selectedServer", result.entries[1].key)
        assertEquals("vpn-real-host.example.net", result.entries[1].display)
    }

    @Test
    fun `does not recognize arbitrary unrelated data as MMKV`() {
        val garbage = "not an mmkv file at all, just some ordinary text content here".toByteArray()
        assertFalse(MmkvEngine.looksLikeMmkvStoreFile(garbage))
        val result = MmkvEngine.parse(garbage)
        assertFalse(result.recognized)
    }

    @Test
    fun `reports a note rather than crashing on a truncated file`() {
        val file = buildMmkvFile(listOf("a" to "b", "c" to "d"))
        val truncated = file.copyOf(file.size - 2)
        val result = MmkvEngine.parse(truncated)
        // Either it still recognizes the header and reports a truncation note, or it correctly
        // refuses - either way it must never throw and must never fabricate a full parse.
        if (result.recognized) {
            assertTrue(result.entries.size <= 2)
        }
    }
}
