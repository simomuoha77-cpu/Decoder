package com.juan.apkdecode

import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

/**
 * Anonymous, read-only retrieval for clearly identified public HTTPS configuration documents.
 * It never supplies credentials, cookies, API keys, device identifiers or custom auth headers.
 * It refuses non-HTTPS URLs, redirects, non-2xx responses and oversized bodies.
 */
object OnlineConfigEngine {
    data class FetchResult(
        val url: String,
        val status: String,
        val bytes: Int = 0,
        val profiles: List<RecoveredProfile> = emptyList(),
        val detail: String = ""
    )

    private const val MAX_BODY_BYTES = 2 * 1024 * 1024
    private const val TIMEOUT_MS = 7000
    private val blockedHosts = listOf(
        "google.com", "googleapis.com", "gstatic.com", "firebaseio.com",
        "crashlytics.com", "app-measurement.com", "facebook.com", "adjust.com",
        "appsflyer.com", "sentry.io", "segment.io"
    )

    fun eligibleReferences(refs: List<RemoteConfigReference>): List<String> = refs
        .filter { it.kind.contains("configuration", true) || it.kind.contains("server-list", true) || it.kind.contains("config/server", true) }
        .map { it.value }
        .filter { it.startsWith("https://", true) && it.length <= 300 }
        .distinct()
        .filter { raw ->
            try {
                val u = URL(raw)
                val host = u.host.lowercase(Locale.US)
                // A bare ".json"/".xml" extension used to qualify a URL here too, which is how
                // ICANN's public gTLD registry list (gtlds.json — nothing to do with this app's
                // own config) got auto-offered for fetching. Require the path to actually say
                // "config" or "server", matching the same tightened rule used when the
                // reference was first surfaced.
                host.isNotBlank() && blockedHosts.none { host == it || host.endsWith(".$it") } &&
                    (u.path.contains("config", true) || u.path.contains("server", true))
            } catch (_: Exception) { false }
        }.take(8)

    fun fetchPublicDocuments(urls: List<String>): List<FetchResult> = urls.map { fetchOne(it) }

    private fun fetchOne(raw: String): FetchResult {
        var connection: HttpURLConnection? = null
        return try {
            val url = URL(raw)
            if (url.protocol != "https") return FetchResult(raw, "SKIPPED", detail = "HTTPS is required")
            connection = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = TIMEOUT_MS
                readTimeout = TIMEOUT_MS
                instanceFollowRedirects = false
                setRequestProperty("Accept", "application/json, application/xml, text/plain;q=0.8")
                setRequestProperty("User-Agent", "JUAN-APK-DECODE/2.6")
                useCaches = false
            }
            val code = connection.responseCode
            if (code == 401 || code == 403) return FetchResult(raw, "AUTH_REQUIRED", detail = "HTTP $code; authorized access is required")
            if (code in 300..399) return FetchResult(raw, "REDIRECT_NOT_FOLLOWED", detail = "HTTP $code; redirects are not followed")
            if (code !in 200..299) return FetchResult(raw, "HTTP_ERROR", detail = "HTTP $code")
            val stream = connection.inputStream
            val out = java.io.ByteArrayOutputStream()
            stream.use { input ->
                val buffer = ByteArray(8192)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    if (out.size() + n > MAX_BODY_BYTES) return FetchResult(raw, "TOO_LARGE", out.size(), detail = "Response exceeds 2 MB limit")
                    out.write(buffer, 0, n)
                }
            }
            val body = out.toString("UTF-8")
            val profiles = LinkedHashMap<String, RecoveredProfile>()
            val root = ProfileClassifier.findRootWrapper(body)
            if (root != null) ProfileClassifier.walk(root, "online:$raw", profiles)
            JsonFragmentFinder.findJsonObjects(body).forEach { fragment ->
                try {
                    val parsed: Any = if (fragment.trim().startsWith("[")) JSONArray(fragment) else JSONObject(fragment)
                    ProfileClassifier.walk(parsed, "online:$raw", profiles)
                } catch (_: Exception) { }
            }
            val xmlLike = body.trimStart().startsWith("<")
            if (profiles.isEmpty() && !xmlLike && !body.trimStart().startsWith("{") && !body.trimStart().startsWith("["))
                FetchResult(raw, "RETRIEVED_UNRECOGNIZED", out.size(), detail = "Downloaded text, but no supported profile objects were recognized")
            else FetchResult(raw, "RETRIEVED", out.size(), profiles.values.toList(), if (profiles.isEmpty()) "No verified profile objects in response" else "${profiles.size} profile(s) recognized")
        } catch (e: Exception) {
            FetchResult(raw, "FAILED", detail = e.javaClass.simpleName + ": " + (e.message ?: "request failed"))
        } finally {
            connection?.disconnect()
        }
    }
}
