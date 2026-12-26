package com.juan.apkdecode

import java.net.HttpURLConnection
import java.net.URL

/** Fetches a configuration URL only after the user explicitly supplies/confirms it.
 * HTTPS only; bounded response size and timeouts. No credential or access-control bypass.
 */
object OnlineConfigFetcher {
    private const val MAX_RESPONSE_BYTES = 10 * 1024 * 1024

    fun fetchHttps(urlText: String): String {
        val url = URL(urlText.trim())
        require(url.protocol.equals("https", ignoreCase = true)) { "Only HTTPS configuration URLs are supported." }
        require(url.host.isNotBlank()) { "A valid host is required." }
        val connection = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 12_000
            readTimeout = 20_000
            instanceFollowRedirects = false
            setRequestProperty("Accept", "application/json, application/xml, text/plain, */*")
            setRequestProperty("User-Agent", "JUAN-APK-DECODE/2.5")
        }
        try {
            val code = connection.responseCode
            if (code !in 200..299) throw IllegalStateException("Configuration service returned HTTP $code. Authentication or provider access may be required.")
            val length = connection.contentLength.toLong()
            require(length <= MAX_RESPONSE_BYTES || length < 0) { "Configuration response exceeds the 10 MB safety limit." }
            val bytes = connection.inputStream.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    total += n
                    require(total <= MAX_RESPONSE_BYTES) { "Configuration response exceeds the 10 MB safety limit." }
                    out.write(buffer, 0, n)
                }
                out.toByteArray()
            }
            return String(bytes, Charsets.UTF_8)
        } finally {
            connection.disconnect()
        }
    }
}
