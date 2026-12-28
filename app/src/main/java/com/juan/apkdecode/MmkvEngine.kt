package com.juan.apkdecode

/**
 * Reads MMKV store files (Tencent's memory-mapped key-value store, used by many Android apps -
 * including REG Tunnel VPN per its own decompiled source - to cache configuration and selected
 * server/network records). MMKV files are NOT shipped inside the APK; they live in the app's
 * private data directory and only exist once the app has actually run, so this engine is only
 * useful once such a file has been imported (e.g. via a rooted file manager) - see the
 * "IMPORT UPDATE RESPONSE / CONFIG" flow, which now also detects and parses these.
 *
 * Format confirmed against an independent open-source parser implementation
 * (https://docs.rs/crate/mmkv-parser), not guessed from memory:
 *  - offset 0: 4-byte little-endian "actual size" of the payload that follows.
 *  - payload begins with one varint of undocumented purpose (skipped).
 *  - then a sequence of (key, value) pairs until the payload is exhausted:
 *      - key: a varint length, then that many UTF-8 bytes.
 *      - value: a varint length, then that many raw bytes - and when the value itself holds a
 *        string, it is DOUBLE length-prefixed (an outer container, then an inner varint-length
 *        string inside it). Other MMKV value types (bool/int/float/bytes) are not individually
 *        decoded here - they are shown as a safe hex/printable fallback instead of guessed.
 *  - the companion "<name>.crc" file (not the store file itself) holds a CRC32 and, for an
 *    encrypted store, an AES-128-CFB IV. An encrypted store's values cannot be read without
 *    that key, which this tool does not have and does not attempt to find.
 */
object MmkvEngine {

    data class Entry(val key: String, val display: String, val rawValue: ByteArray)
    data class ParseResult(val recognized: Boolean, val entries: List<Entry>, val note: String?)

    private fun u32le(buf: ByteArray, off: Int): Long =
        (buf[off].toLong() and 0xFF) or ((buf[off + 1].toLong() and 0xFF) shl 8) or
        ((buf[off + 2].toLong() and 0xFF) shl 16) or ((buf[off + 3].toLong() and 0xFF) shl 24)

    /** A cheap, non-destructive check: does the 4-byte header plausibly describe this file's
     *  own length? Used to decide whether to even attempt the full parse. */
    fun looksLikeMmkvStoreFile(bytes: ByteArray): Boolean {
        if (bytes.size < 5) return false
        val len = u32le(bytes, 0)
        return len in 1..(bytes.size - 4).toLong()
    }

    /** Reads one protobuf-style varint starting at `pos`. Returns (bytesConsumedPosition, value)
     *  or null if it runs past `end` or exceeds a sane number of continuation bytes (corrupt
     *  data, not a real varint). */
    private fun readVarint(buf: ByteArray, pos: Int, end: Int): Pair<Int, Long>? {
        var p = pos
        var shift = 0
        var result = 0L
        while (p < end && shift < 64) {
            val b = buf[p].toInt() and 0xFF
            result = result or ((b.toLong() and 0x7F) shl shift)
            p += 1
            if (b and 0x80 == 0) return Pair(p, result)
            shift += 7
        }
        return null
    }

    /** A "container" is MMKV's basic unit: a varint length, then that many raw bytes. */
    private fun readContainer(buf: ByteArray, pos: Int, end: Int): Pair<Int, ByteArray>? {
        val (afterLen, len) = readVarint(buf, pos, end) ?: return null
        if (len < 0 || len > Int.MAX_VALUE) return null
        val dataEnd = afterLen + len.toInt()
        if (dataEnd > end || dataEnd < afterLen) return null // overflow or past bounds
        return Pair(dataEnd, buf.copyOfRange(afterLen, dataEnd))
    }

    private fun isMostlyPrintable(bytes: ByteArray): Boolean {
        if (bytes.isEmpty()) return false
        var printable = 0
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            if (v in 0x20..0x7E || v == '\n'.code || v == '\r'.code || v == '\t'.code) printable++
        }
        return printable >= bytes.size * 3 / 4
    }

    private fun describeValue(valueBytes: ByteArray): String {
        // A string value is itself one more length-prefixed container inside the outer one.
        val inner = readContainer(valueBytes, 0, valueBytes.size)
        if (inner != null && inner.first == valueBytes.size && isMostlyPrintable(inner.second)) {
            return String(inner.second, Charsets.UTF_8)
        }
        if (isMostlyPrintable(valueBytes)) {
            return String(valueBytes, Charsets.ISO_8859_1)
        }
        val hexCap = valueBytes.take(64).joinToString("") { "%02x".format(it) }
        val suffix = if (valueBytes.size > 64) "... (${valueBytes.size} bytes total, not a recognized string - raw type not decoded)" else " (${valueBytes.size} bytes, raw type not decoded)"
        return "0x$hexCap$suffix"
    }

    fun parse(bytes: ByteArray, maxEntries: Int = 4000): ParseResult {
        return try {
            if (bytes.size < 5) return ParseResult(false, emptyList(), "file too small to be an MMKV store")
            val payloadLen = u32le(bytes, 0)
            if (payloadLen <= 0 || payloadLen > bytes.size - 4) {
                return ParseResult(false, emptyList(),
                    "header size field ($payloadLen) does not fit this file (${bytes.size} bytes) - not recognized as an uncompressed MMKV store. It may be encrypted (needs the app's AES key from its own code, which this tool does not derive or guess), or this isn't an MMKV file at all.")
            }
            val end = 4 + payloadLen.toInt()
            val leading = readVarint(bytes, 4, end)
                ?: return ParseResult(false, emptyList(), "could not read the leading varint - file looks truncated or corrupted")
            var pos = leading.first
            val entries = mutableListOf<Entry>()
            while (pos < end && entries.size < maxEntries) {
                val keyRes = readContainer(bytes, pos, end) ?: break
                val valRes = readContainer(bytes, keyRes.first, end) ?: break
                val key = try { String(keyRes.second, Charsets.UTF_8) } catch (_: Exception) { "<undecodable key>" }
                entries.add(Entry(key, describeValue(valRes.second), valRes.second))
                pos = valRes.first
            }
            val note = if (pos < end) "stopped at byte $pos of $end - remaining bytes did not parse as another key/value pair (truncated file, or an entry type this engine doesn't model)" else null
            ParseResult(true, entries, note)
        } catch (t: Throwable) {
            ParseResult(false, emptyList(), "parse error: ${t.javaClass.name}: ${t.message}")
        }
    }
}
