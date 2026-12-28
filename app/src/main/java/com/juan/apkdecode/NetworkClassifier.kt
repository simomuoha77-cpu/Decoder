package com.juan.apkdecode

/**
 * Labels static host/IP indicators. A VPN_CANDIDATE is only an unclassified public address,
 * never proof that the address is a VPN endpoint or that a server is reachable.
 */
enum class NetworkIndicatorKind {
    VPN_CANDIDATE,
    DNS_RESOLVER,
    SDK_OR_CLOUD_SERVICE,
    PRIVATE_OR_RESERVED,
    PLACEHOLDER_OR_TEST,
}

data class ClassifiedIndicator(
    val value: String,
    val kind: NetworkIndicatorKind,
    val reason: String
)

object NetworkClassifier {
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

    private val publicDnsHosts = mapOf(
        "dns.google" to "Google Public DNS",
        "one.one.one.one" to "Cloudflare DNS",
        "cloudflare-dns.com" to "Cloudflare DNS",
        "dns.quad9.net" to "Quad9 DNS",
        "dns.adguard-dns.com" to "AdGuard DNS"
    )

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
        ".cloudflare.com" to "Cloudflare service",
        ".fastly.net" to "Fastly CDN",
        ".facebook.com" to "Meta/Facebook SDK",
        ".fbcdn.net" to "Meta/Facebook CDN",
        ".unity3d.com" to "Unity SDK",
        ".adjust.com" to "Adjust attribution SDK",
        ".appsflyer.com" to "AppsFlyer attribution SDK",
        ".onesignal.com" to "OneSignal push-notification SDK",
        ".admob.com" to "Google AdMob SDK",
        ".doubleclick.net" to "Google Ad SDK",
        ".sentry.io" to "Sentry crash-reporting SDK"
    )

    private val testSuffixes = listOf(".example", ".example.com", ".example.org", ".example.net", ".invalid", ".test", ".localhost", ".local")

    fun classifyIp(ip: String): ClassifiedIndicator {
        val value = ip.trim().removePrefix("[").removeSuffix("]")
        publicDnsIps[value]?.let {
            return ClassifiedIndicator(value, NetworkIndicatorKind.DNS_RESOLVER,
                "Matches a known public DNS resolver ($it); this is a resolver indicator, not evidence of a VPN server")
        }
        if (value == "0.0.0.0" || value == "255.255.255.255") {
            return ClassifiedIndicator(value, NetworkIndicatorKind.PLACEHOLDER_OR_TEST,
                "Unspecified/broadcast IPv4 address; not a usable remote VPN server address")
        }
        if (isPrivateOrReservedIpv4(value) || isReservedIpv6(value)) {
            return ClassifiedIndicator(value, NetworkIndicatorKind.PRIVATE_OR_RESERVED,
                "Private, loopback, link-local, documentation, multicast or reserved address range; not a public VPN endpoint")
        }
        return ClassifiedIndicator(value, NetworkIndicatorKind.VPN_CANDIDATE,
            "Public IP not matched to a known DNS resolver or reserved range — unconfirmed candidate only")
    }

    fun classifyHost(host: String): ClassifiedIndicator {
        val value = host.trim().trimEnd('.').lowercase()
        if (value.matches(Regex("^(\\d{1,3}\\.){3}\\d{1,3}$")) || value.contains(':')) return classifyIp(value)
        if (value.isBlank() || PlaceholderValues.isPlaceholderHost(value) ||
            value == "localhost" || value == "localhost.localdomain" || testSuffixes.any { value == it.removePrefix(".") || value.endsWith(it) }) {
            return ClassifiedIndicator(host, NetworkIndicatorKind.PLACEHOLDER_OR_TEST,
                "Placeholder, loopback name or reserved test/local domain; not a recovered public VPN endpoint")
        }
        publicDnsHosts[value]?.let {
            return ClassifiedIndicator(host, NetworkIndicatorKind.DNS_RESOLVER,
                "Known public DNS resolver hostname ($it), not evidence of a VPN server")
        }
        for ((suffix, label) in sdkCloudHostSuffixes) {
            val root = suffix.removePrefix(".")
            if (value == root || value.endsWith(suffix)) {
                return ClassifiedIndicator(host, NetworkIndicatorKind.SDK_OR_CLOUD_SERVICE,
                    "$label domain; ordinary SDK/cloud infrastructure is not automatically an app-specific VPN endpoint")
            }
        }
        return ClassifiedIndicator(host, NetworkIndicatorKind.VPN_CANDIDATE,
            "Not matched to a known placeholder, DNS, SDK, cloud or CDN classification — unconfirmed candidate only")
    }

    fun classifyIps(ips: List<String>): List<ClassifiedIndicator> = ips.map { classifyIp(it) }
    fun classifyHosts(hosts: List<String>): List<ClassifiedIndicator> = hosts.map { classifyHost(it) }

    private fun isPrivateOrReservedIpv4(ip: String): Boolean {
        val parts = ip.split('.').map { it.toIntOrNull() ?: return false }
        if (parts.size != 4 || parts.any { it !in 0..255 }) return false
        val a = parts[0]; val b = parts[1]; val c = parts[2]
        return when {
            a == 10 -> true                         // RFC 1918
            a == 172 && b in 16..31 -> true         // RFC 1918
            a == 192 && b == 168 -> true             // RFC 1918
            a == 127 || a == 0 -> true               // loopback / this network
            a == 169 && b == 254 -> true              // link-local
            a == 100 && b in 64..127 -> true          // carrier-grade NAT
            a == 192 && b == 0 && c == 2 -> true      // TEST-NET-1
            a == 198 && b == 51 && c == 100 -> true   // TEST-NET-2
            a == 203 && b == 0 && c == 113 -> true    // TEST-NET-3
            a == 192 && b == 0 -> true                // IETF protocol assignments
            a == 198 && b in 18..19 -> true           // benchmarking
            a in 224..239 -> true                     // multicast
            a >= 240 -> true                           // reserved/future use
            else -> false
        }
    }

    /** Only examines literal IPv6 text; it never performs hostname resolution. */
    private fun isReservedIpv6(value: String): Boolean {
        val ip = value.lowercase()
        if (!ip.contains(':')) return false
        return ip == "::" || ip == "::1" || ip.startsWith("fc") || ip.startsWith("fd") ||
            ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb") ||
            ip.startsWith("ff") || ip.startsWith("2001:db8:")
    }
}
