package com.juan.apkdecode

import org.junit.Assert.assertEquals
import org.junit.Test

class NetworkClassifierTest {
    @Test fun unspecifiedAddressIsPlaceholderNotCandidate() {
        assertEquals(NetworkIndicatorKind.PLACEHOLDER_OR_TEST, NetworkClassifier.classifyIp("0.0.0.0").kind)
    }

    @Test fun localhostAndExampleDomainsArePlaceholders() {
        assertEquals(NetworkIndicatorKind.PLACEHOLDER_OR_TEST, NetworkClassifier.classifyHost("localhost").kind)
        assertEquals(NetworkIndicatorKind.PLACEHOLDER_OR_TEST, NetworkClassifier.classifyHost("api.example.com").kind)
    }

    @Test fun publicDnsAddressesAreNotVpnCandidates() {
        assertEquals(NetworkIndicatorKind.DNS_RESOLVER, NetworkClassifier.classifyIp("1.1.1.1").kind)
        assertEquals(NetworkIndicatorKind.DNS_RESOLVER, NetworkClassifier.classifyIp("8.8.8.8").kind)
        assertEquals(NetworkIndicatorKind.DNS_RESOLVER, NetworkClassifier.classifyHost("dns.google").kind)
        assertEquals(NetworkIndicatorKind.DNS_RESOLVER, NetworkClassifier.classifyHost("1.1.1.1").kind)
    }

    @Test fun awsAndCloudfrontDomainsAreInfrastructureNotVpnCandidates() {
        assertEquals(NetworkIndicatorKind.SDK_OR_CLOUD_SERVICE, NetworkClassifier.classifyHost("ec2.us-east-1.amazonaws.com").kind)
        assertEquals(NetworkIndicatorKind.SDK_OR_CLOUD_SERVICE, NetworkClassifier.classifyHost("d3p01qnwfbh9lw.cloudfront.net").kind)
        assertEquals(NetworkIndicatorKind.SDK_OR_CLOUD_SERVICE, NetworkClassifier.classifyHost("amazonaws.com").kind)
    }

    @Test fun documentationRangesAreReserved() {
        assertEquals(NetworkIndicatorKind.PRIVATE_OR_RESERVED, NetworkClassifier.classifyIp("192.0.2.10").kind)
        assertEquals(NetworkIndicatorKind.PRIVATE_OR_RESERVED, NetworkClassifier.classifyIp("198.51.100.12").kind)
        assertEquals(NetworkIndicatorKind.PRIVATE_OR_RESERVED, NetworkClassifier.classifyIp("203.0.113.9").kind)
    }

    @Test fun unknownPublicAddressRemainsOnlyAnUnconfirmedCandidate() {
        val result = NetworkClassifier.classifyIp("45.67.89.10")
        assertEquals(NetworkIndicatorKind.VPN_CANDIDATE, result.kind)
    }
}
