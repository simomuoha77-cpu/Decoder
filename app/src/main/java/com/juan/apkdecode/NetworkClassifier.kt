package com.juan.apkdecode

/**
 * Labels the unconfirmed host/IP indicators already collected by [CandidateIndicators] so the
 * Network Analysis screen can separate likely VPN server candidates from addresses that are
 * almost certainly something else entirely (a public DNS resolver, an SDK/cloud/CDN endpoint, or
 * a private/reserved IP range that can never be a real internet VPN server).
 *
 * This is heuristic labelling over static evidence, exactly like the rest of this analyzer: a
 * label here is not a verification that the address is or is not reachable, and a host/IP that
 * matches none of the known lists below is reported as a VPN candidate by elimination, not as a
 * confirmed server.
 */
enum class NetworkIndicatorKind {
    VPN_CANDIDATE,
    DNS_RESOLVER,
    SDK_OR_CLOUD_SERVICE,
    PRIVATE_OR_RESERVED,
}

data class ClassifiedIndicator(
    val value: String,
    val kind: NetworkIndicatorKind,
    val reason: String
)

object NetworkClassifier {

    // Well-known public DNS resolvers. An app bundling one of these as a fallback/bootstrap
    // resolver is completely ordinary and is not itself a VPN server address.
    private val publicDnsIps = mapOf(
        "8.8.8.8" to "Google Public DNS", "8.8.4.4" to "Google Public DNS",
        "1.1.1.1" to "Cloudflare DNS", "1.0.0.1" to "Cloudflare DNS",
        "9.9.9.9" to "Quad9 DNS", "149.112.112.112" to "Quad9 DNS",
        "208.67.222.222" to "OpenDNS", "208.67.220.220" to "OpenDNS",
        "76.76.2.0" to "Control D DNS", "76.76.10.0" to "Control D DNS",
        "94.140.14.14" to "AdGuard DNS", "94.140.15.15" to "AdGuard DNS",
        "64.6.64.6" to "Verisign DNS", "64.6.65.6" to "Verisign DNS",
        "4.2.2.1" to "Level3/CenturyLink DNS", "4.2.2.2" to "Level3/CenturyLink DNS"
    )

    // Domain suffixes that belong to common Android SDK / cloud / CDN providers rather than an
    // app's own backend. Not exhaustive — anything not matched here still falls through to
    // VPN_CANDIDATE, so this list only ever narrows the candidate set, never silently drops data.
    private val sdkCloudHostSuffixes = listOf(
        ".googleapis.com" to "Google API/SDK endpoint",
        ".gstatic.com" to "Google static-asset CDN",
        ".google.com" to "Google service",
        ".googleusercontent.com" to "Google-hosted content",
        ".firebaseio.com" to "Firebase Realtime Database",
        ".firebaseapp.com" to "Firebase Hosting",
        ".crashlytics.com" to "Firebase Crashlytics",
        ".app-measurement.com" to "Firebase/Google Analytics",
        ".android.com" to "Android platform service",
        ".amazonaws.com" to "Amazon Web Services",
        ".cloudfront.net" to "AWS CloudFront CDN",
        ".akamai.net" to "Akamai CDN",
        ".akamaized.net" to "Akamai CDN",
        ".cloudflare.com" to "Cloudflare",
        ".fastly.net" to "Fastly CDN",
        ".facebook.com" to "Meta/Facebook SDK",
        ".fbcdn.net" to "Meta/Facebook CDN",
        ".unity3d.com" to "Unity SDK",
        ".unityads.unity3d.com" to "Unity Ads SDK",
        ".adjust.com" to "Adjust attribution SDK",
        ".appsflyer.com" to "AppsFlyer attribution SDK",
        ".onesignal.com" to "OneSignal push-notification SDK",
        ".admob.com" to "Google AdMob SDK",
        ".doubleclick.net" to "Google Ad SDK",
        ".sentry.io" to "Sentry crash-reporting SDK"
    )

    fun classifyIp(ip: String): ClassifiedIndicator {
        publicDnsIps[ip]?.let {
            return ClassifiedIndicator(ip, NetworkIndicatorKind.DNS_RESOLVER, "Matches a known public DNS resolver ($it); apps commonly bundle this as a fallback/bootstrap resolver, not as their own server")
        }
        if (isPrivateOrReserved(ip)) {
            return ClassifiedIndicator(ip, NetworkIndicatorKind.PRIVATE_OR_RESERVED, "Private or reserved address range (e.g. RFC 1918/loopback/link-local); cannot be a reachable internet VPN server")
        }
        return ClassifiedIndicator(ip, NetworkIndicatorKind.VPN_CANDIDATE, "Public IP not matched to a known DNS resolver or reserved range — unconfirmed candidate")
    }

    fun classifyHost(host: String): ClassifiedIndicator {
        val lower = host.lowercase()
        for ((suffix, label) in sdkCloudHostSuffixes) {
            if (lower.endsWith(suffix)) {
                return ClassifiedIndicator(host, NetworkIndicatorKind.SDK_OR_CLOUD_SERVICE, "$label domain, not an app-specific VPN endpoint")
            }
        }
        return ClassifiedIndicator(host, NetworkIndicatorKind.VPN_CANDIDATE, "Not matched to a known SDK/cloud/CDN domain — unconfirmed candidate")
    }

    fun classifyIps(ips: List<String>): List<ClassifiedIndicator> = ips.map { classifyIp(it) }
    fun classifyHosts(hosts: List<String>): List<ClassifiedIndicator> = hosts.map { classifyHost(it) }

    private fun isPrivateOrReserved(ip: String): Boolean {
        val parts = ip.split('.').mapNotNull { it.toIntOrNull() }
        if (parts.size != 4 || parts.any { it !in 0..255 }) return false
        val a = parts[0]; val b = parts[1]
        return when {
            a == 10 -> true                      // 10.0.0.0/8
            a == 172 && b in 16..31 -> true       // 172.16.0.0/12
            a == 192 && b == 168 -> true          // 192.168.0.0/16
            a == 127 -> true                      // loopback
            a == 0 -> true                        // "this network"
            a == 169 && b == 254 -> true           // link-local
            a == 100 && b in 64..127 -> true       // carrier-grade NAT (RFC 6598)
            a == 192 && b == 0 -> true             // 192.0.0.0/24 (IETF protocol assignments)
            a == 198 && b in 18..19 -> true        // benchmarking (RFC 2544)
            a == 224 -> true                       // multicast base octet (224.0.0.0/4 starts here)
            a >= 240 -> true                       // reserved/future use + broadcast
            else -> false
        }
    }
}
