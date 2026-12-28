package com.juan.apkdecode

import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.net.URLDecoder
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream
import java.util.zip.ZipInputStream

/**
 * Offline, bounded decode assistant. It only transforms data already present in the APK or
 * explicitly supplied by the user. It never executes APK code, contacts a server, brute-forces
 * credentials, or claims that an unknown ciphertext was decrypted.
 */
object AutoDecodeBot {
    data class Candidate(val text: String, val method: String, val depth: Int)

    private const val MAX_DEPTH = 3
    private const val MAX_CANDIDATES = 80
    private const val MAX_INPUT_CHARS = 2 * 1024 * 1024
    private const val MAX_OUTPUT_BYTES = 2 * 1024 * 1024
    private val b64 = Regex("^[A-Za-z0-9_+/\\-]{20,}={0,2}$")
    private val hex = Regex("^(?:[0-9a-fA-F]{2}){12,}$")

    fun expand(source: String): List<Candidate> {
        if (source.isBlank() || source.length > MAX_INPUT_CHARS) return emptyList()
        val results = LinkedHashMap<String, Candidate>()
        val queue = ArrayDeque<Candidate>()
        queue.add(Candidate(source, "original", 0))
        while (queue.isNotEmpty() && results.size < MAX_CANDIDATES) {
            val current = queue.removeFirst()
            if (current.depth >= MAX_DEPTH) continue
            val next = decodeOne(current.text)
            for (candidate in next) {
                if (candidate.text.isBlank() || candidate.text == current.text) continue
                val key = candidate.method + "|" + candidate.text.take(4096)
                if (results.containsKey(key)) continue
                val item = Candidate(candidate.text, candidate.method, current.depth + 1)
                results[key] = item
                if (looksUseful(item.text)) queue.add(item)
                if (results.size >= MAX_CANDIDATES) break
            }
        }
        return results.values.filter { looksUseful(it.text) }
    }

    private fun decodeOne(text: String): List<Candidate> {
        val out = mutableListOf<Candidate>()
        // URL percent encoding (keep '+' literal, as it is common in Base64 payloads).
        if (text.contains('%')) runCatching { URLDecoder.decode(text.replace("+", "%2B"), "UTF-8") }
            .getOrNull()?.takeIf { it != text }?.let { out.add(Candidate(it, "URL percent decode", 0)) }

        val trimmed = text.trim()
        if (b64.matches(trimmed)) {
            val decoded = runCatching {
                val normalized = trimmed.replace('-', '+').replace('_', '/')
                val padded = normalized.padEnd((normalized.length + 3) / 4 * 4, '=')
                Base64.decode(padded, Base64.DEFAULT)
            }.getOrNull()
            decoded?.let { bytes -> printableText(bytes)?.let { out.add(Candidate(it, "Base64 decode", 0)) } }
        }
        if (hex.matches(trimmed)) {
            val bytes = runCatching { ByteArray(trimmed.length / 2) { i ->
                ((trimmed.substring(i * 2, i * 2 + 2).toInt(16))).toByte()
            } }.getOrNull()
            bytes?.let { printableText(it)?.let { s -> out.add(Candidate(s, "Hex decode", 0)) } }
        }

        // Recognise explicit encrypted envelopes. Decryption is attempted only when the APK
        // itself supplies a complete key, IV/nonce and ciphertext; there is no key guessing.
        decryptExplicitEnvelope(trimmed)?.let { out.add(Candidate(it, "AES decrypt (embedded key)", 0)) }

        // Compressed content may be represented as a Base64 blob; try gzip/zlib on decoded bytes.
        val compressedBytes = if (b64.matches(trimmed)) runCatching {
            val n = trimmed.replace('-', '+').replace('_', '/')
            Base64.decode(n.padEnd((n.length + 3) / 4 * 4, '='), Base64.DEFAULT)
        }.getOrNull() else null
        val raw = compressedBytes ?: text.toByteArray(Charsets.ISO_8859_1)
        decompress(raw, true)?.let { printableText(it)?.let { s -> out.add(Candidate(s, "GZIP decompress", 0)) } }
        decompress(raw, false)?.let { printableText(it)?.let { s -> out.add(Candidate(s, "ZLIB decompress", 0)) } }
        extractZipEntries(raw).forEach { (name, content) ->
            printableText(content)?.let { decoded -> out.add(Candidate(decoded, "ZIP entry: $name", 0)) }
        }
        return out
    }

    private fun decryptExplicitEnvelope(json: String): String? = runCatching {
        if (!json.startsWith("{") || json.length > MAX_INPUT_CHARS) return null
        val obj = JSONObject(json)
        fun field(vararg names: String): String? {
            for (name in names) if (obj.has(name) && !obj.isNull(name)) return obj.optString(name).takeIf { it.isNotBlank() }
            return null
        }
        val algorithm = field("algorithm", "cipher", "transformation")?.uppercase() ?: return null
        if (!algorithm.startsWith("AES")) return null
        val keyText = field("key", "secretKey", "aesKey") ?: return null
        val ivText = field("iv", "nonce") ?: return null
        val dataText = field("ciphertext", "encrypted", "data", "payload") ?: return null
        val key = decodeMaterial(keyText) ?: return null
        val iv = decodeMaterial(ivText) ?: return null
        val data = decodeMaterial(dataText) ?: return null
        if (key.size !in setOf(16, 24, 32) || data.isEmpty()) return null
        val transformation = when {
            algorithm.contains("GCM") -> "AES/GCM/NoPadding"
            algorithm.contains("CBC") -> "AES/CBC/PKCS5Padding"
            else -> return null
        }
        val cipher = Cipher.getInstance(transformation)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"),
            if (transformation.contains("GCM")) javax.crypto.spec.GCMParameterSpec(128, iv) else IvParameterSpec(iv))
        printableText(cipher.doFinal(data))
    }.getOrNull()

    private fun decodeMaterial(value: String): ByteArray? {
        val s = value.trim()
        if (s.matches(Regex("^(?:[0-9a-fA-F]{2})+$"))) return runCatching {
            ByteArray(s.length / 2) { i -> s.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        }.getOrNull()
        return runCatching {
            val normalized = s.replace('-', '+').replace('_', '/')
            Base64.decode(normalized.padEnd((normalized.length + 3) / 4 * 4, '='), Base64.DEFAULT)
        }.getOrNull() ?: s.toByteArray(Charsets.UTF_8)
    }

    private fun decompress(bytes: ByteArray, gzip: Boolean): ByteArray? = runCatching {
        val stream = if (gzip) GZIPInputStream(ByteArrayInputStream(bytes)) else InflaterInputStream(ByteArrayInputStream(bytes))
        stream.use { input ->
            val out = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            var total = 0
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                total += count
                if (total > MAX_OUTPUT_BYTES) return null
                out.write(buffer, 0, count)
            }
            out.toByteArray()
        }
    }.getOrNull()


    /** Extracts text-like members from an explicitly detected ZIP payload with strict limits. */
    private fun extractZipEntries(bytes: ByteArray): List<Pair<String, ByteArray>> {
        if (bytes.size < 4 || bytes[0] != 'P'.code.toByte() || bytes[1] != 'K'.code.toByte()) return emptyList()
        val results = mutableListOf<Pair<String, ByteArray>>()
        var totalOutput = 0
        return runCatching {
            ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
                var entry = zip.nextEntry
                var count = 0
                while (entry != null && count++ < 20 && results.size < 20) {
                    if (!entry.isDirectory) {
                        val out = java.io.ByteArrayOutputStream()
                        val buffer = ByteArray(8192)
                        var entryBytes = 0
                        while (true) {
                            val read = zip.read(buffer)
                            if (read < 0) break
                            entryBytes += read
                            totalOutput += read
                            if (entryBytes > 512 * 1024 || totalOutput > MAX_OUTPUT_BYTES) {
                                // Do not closeEntry(): that can drain an oversized compressed member.
                                return@use results
                            }
                            out.write(buffer, 0, read)
                        }
                        if (out.size() > 0) results.add(entry.name.take(180) to out.toByteArray())
                    }
                    entry = zip.nextEntry
                }
            }
            results
        }.getOrDefault(emptyList())
    }

    private fun printableText(bytes: ByteArray): String? {
        if (bytes.isEmpty() || bytes.size > MAX_OUTPUT_BYTES) return null
        val text = String(bytes, Charsets.UTF_8).trim('\u0000', '\u0001', '\u0002', '\u0003', '\u0004', '\u0005', '\u0006', '\u0007', '\u0008')
        if (text.length < 8 || text.count { it == '\uFFFD' } > text.length / 20) return null
        if (text.any { it == '\u0000' || (it.code < 9) }) return null
        return text
    }

    private fun looksUseful(text: String): Boolean {
        val lower = text.lowercase()
        return text.count { it == '{' || it == '}' || it == ':' } >= 3 ||
            listOf("serveriphost", "slowdnshost", "v2rayaddress", "serverprotocol", "payload", "sni", "bughost", "ssh_host", "wireguard", "openvpn").any { lower.contains(it) } ||
            Regex("(?:https?|socks5?|vmess|vless|trojan|ss|ssh)://", RegexOption.IGNORE_CASE).containsMatchIn(text)
    }
}
