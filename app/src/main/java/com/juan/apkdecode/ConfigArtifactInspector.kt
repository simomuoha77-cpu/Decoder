package com.juan.apkdecode

import kotlin.math.ln

/**
 * Identifies configuration-bearing assets that cannot yet be converted into a usable profile.
 * It deliberately reports evidence and limitations rather than guessing keys or inventing hosts.
 */
object ConfigArtifactInspector {
    data class Finding(
        val entryName: String,
        val kind: String,
        val detail: String,
        val byteCount: Int
    )

    fun inspect(entryName: String, bytes: ByteArray): Finding? {
        val name = entryName.lowercase()
        val archivePath = name.substringAfterLast("!/")
        if (!archivePath.startsWith("assets/") && !archivePath.startsWith("res/raw/")) return null
        if (!(archivePath.contains("config") || archivePath.contains("custom") || archivePath.contains("v2ray") || archivePath.contains("inject") || archivePath.endsWith(".ovpn"))) return null
        if (bytes.isEmpty()) return null

        val text = bytes.toString(Charsets.UTF_8).trim()
        if (text.isNotEmpty() && text.any { it == '\uFFFD' }) return null

        val placeholderCount = Regex("%(?:[0-9]+\\$)?[sdif]").findAll(text).count()
        if (placeholderCount >= 2) {
            return Finding(entryName, "CONFIGURATION TEMPLATE",
                "$placeholderCount format placeholders (for example %s/%d); this is a template, not a populated server profile.", bytes.size)
        }

        val base64Like = text.length >= 512 && text.length % 4 in 0..3 &&
            text.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' || it == '-' || it == '_' || it.isWhitespace() }
        if (base64Like) {
            val compact = text.filterNot { it.isWhitespace() }
            val decoded = runCatching {
                decodeBase64(compact)
            }.getOrNull()
            if (decoded != null && decoded.size >= 256) {
                val entropy = entropy(decoded)
                val printableRatio = decoded.count { (it.toInt() and 0xff) in 32..126 || it == 10.toByte() || it == 13.toByte() }.toDouble() / decoded.size
                if (entropy >= 7.0 && printableRatio < 0.55) {
                    return Finding(entryName, "OPAQUE HIGH-ENTROPY PAYLOAD",
                        "Base64-like data decodes to ${decoded.size} bytes with ${"%.2f".format(java.util.Locale.US, entropy)} bits/byte entropy. Likely encrypted or compressed binary; no matching key/IV or plaintext profile was recovered. The APK may decrypt it at runtime.", bytes.size)
                }
                val decodedText = decoded.toString(Charsets.UTF_8)
                if (decodedText.contains("ServerIPHost", true) || decodedText.contains("vless://", true) || decodedText.contains("vmess://", true)) {
                    return Finding(entryName, "DECODED CONFIGURATION TEXT",
                        "Base64 decoding exposed configuration-like text; profile parsing is also applied to this decoded content.", bytes.size)
                }
            }
        }

        if (archivePath.endsWith(".ovpn") && Regex("(?im)^\\s*remote\\s+0\\.0\\.0\\.0(?:\\s|$)").containsMatchIn(text)) {
            return Finding(entryName, "OPENVPN PLACEHOLDER",
                "The remote endpoint is 0.0.0.0, an unspecified placeholder; this file does not provide a real server address.", bytes.size)
        }
        return null
    }

    /** Small platform-independent Base64 decoder (minSdk 23; java.util.Base64 is API 26). */
    private fun decodeBase64(value: String): ByteArray? {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val lookup = IntArray(128) { -1 }
        alphabet.forEachIndexed { index, char -> lookup[char.code] = index }
        val output = ByteArray(value.length * 3 / 4 + 3)
        var out = 0
        var buffer = 0
        var bits = 0
        var paddingStarted = false
        for (char in value) {
            if (char == '=') { paddingStarted = true; continue }
            if (char.code >= lookup.size || paddingStarted) return null
            val digit = when (char) {
                '-' -> 62
                '_' -> 63
                else -> lookup[char.code]
            }
            if (digit < 0) return null
            buffer = (buffer shl 6) or digit
            bits += 6
            if (bits >= 8) {
                bits -= 8
                output[out++] = (buffer shr bits).toByte()
                buffer = buffer and ((1 shl bits) - 1)
            }
        }
        if (bits == 6) return null
        return output.copyOf(out)
    }

    private fun entropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val counts = IntArray(256)
        bytes.forEach { counts[it.toInt() and 0xff]++ }
        var result = 0.0
        counts.forEach { count ->
            if (count > 0) {
                val p = count.toDouble() / bytes.size
                result -= p * (ln(p) / ln(2.0))
            }
        }
        return result
    }
}
