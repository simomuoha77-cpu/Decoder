package com.juan.apkdecode

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * Builds a minimal, synthetic DEX-shaped byte buffer (valid "dex" magic, a string_ids table and
 * string_data section) by hand, so DexEngine.extractStrings can be tested deterministically
 * without needing a real compiled APK.
 */
class DexEngineTest {

    private fun buildFakeDex(strings: List<String>): ByteArray {
        val stringData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        val headerSize = 112
        val stringIdsOffset = headerSize
        val stringIdsSize = strings.size * 4
        val dataStart = stringIdsOffset + stringIdsSize

        for ((i, s) in strings.withIndex()) {
            offsets[i] = dataStart + stringData.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            // ULEB128-encode the UTF-16 length (equal to char count here, ASCII-only test strings).
            var len = s.length
            while (true) {
                var b = len and 0x7F
                len = len ushr 7
                if (len != 0) b = b or 0x80
                stringData.write(b)
                if (len == 0) break
            }
            stringData.write(utf8)
            stringData.write(0) // NUL terminator
        }

        val total = dataStart + stringData.size()
        val buf = ByteArray(total)
        buf[0] = 'd'.code.toByte(); buf[1] = 'e'.code.toByte(); buf[2] = 'x'.code.toByte()

        fun putU32(offset: Int, value: Int) {
            buf[offset] = (value and 0xFF).toByte()
            buf[offset + 1] = ((value shr 8) and 0xFF).toByte()
            buf[offset + 2] = ((value shr 16) and 0xFF).toByte()
            buf[offset + 3] = ((value shr 24) and 0xFF).toByte()
        }
        putU32(56, strings.size)        // string_ids_size
        putU32(60, stringIdsOffset)     // string_ids_off
        for ((i, off) in offsets.withIndex()) putU32(stringIdsOffset + i * 4, off)

        val dataBytes = stringData.toByteArray()
        System.arraycopy(dataBytes, 0, buf, dataStart, dataBytes.size)
        return buf
    }

    @Test
    fun `extracts known string constants from a synthetic dex string pool`() {
        val expected = listOf("ServerIPHost", "OVPNUser", "https://api.example.com/servers.json", "x")
        val dex = buildFakeDex(expected)
        val extracted = DexEngine.extractStrings(dex)

        // "x" is dropped: extractStrings requires length >= 3 to filter out noise single/double chars.
        assertTrue(extracted.contains("ServerIPHost"))
        assertTrue(extracted.contains("OVPNUser"))
        assertTrue(extracted.contains("https://api.example.com/servers.json"))
        assertTrue(extracted.none { it == "x" })
    }

    @Test
    fun `returns empty list for data without the dex magic`() {
        val notDex = ByteArray(200) { 0 }
        assertEquals(0, DexEngine.extractStrings(notDex).size)
    }

    @Test
    fun `returns empty list for a truncated buffer`() {
        val tooShort = "dex\n035\u0000".toByteArray(Charsets.US_ASCII)
        assertEquals(0, DexEngine.extractStrings(tooShort).size)
    }

    @Test
    fun `schemaFieldHitCount counts recognised profile field names`() {
        val strings = listOf("ServerIPHost", "OVPNUser", "randomNoise", "V2rayUUID")
        assertEquals(3, DexEngine.schemaFieldHitCount(strings))
    }
}
