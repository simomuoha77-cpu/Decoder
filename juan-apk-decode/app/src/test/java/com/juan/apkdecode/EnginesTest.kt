package com.juan.apkdecode

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class JsonFragmentFinderTest {

    @Test
    fun `isolates a json object embedded in surrounding noise text`() {
        val noisy = "garbage-before-it &*(^%\n" +
            """{"Name":"Test Node","ServerIPHost":"vpn.example.com","ServerProtocol":"OVPN"}""" +
            "\ntrailing noise \u0001\u0002"
        val fragments = JsonFragmentFinder.findJsonObjects(noisy)
        assertTrue(fragments.any { it.contains("\"Name\":\"Test Node\"") })
    }

    @Test
    fun `does not find a fragment when no recognised anchor key is present`() {
        val noisy = """just some text {"unrelated":"object","x":1} more text"""
        val fragments = JsonFragmentFinder.findJsonObjects(noisy)
        assertTrue(fragments.none { it.contains("unrelated") })
    }

    @Test
    fun `handles a Servers array document as a whole`() {
        val doc = """{"Version":"1.0","Servers":[{"Name":"A","ServerIPHost":"a.com","ServerProtocol":"OVPN"}]}"""
        val fragments = JsonFragmentFinder.findJsonObjects(doc)
        assertTrue(fragments.any { it == doc })
    }
}

class CandidateIndicatorsTest {

    @Test
    fun `extracts hostnames while ignoring common google infrastructure domains`() {
        val text = "connect to vpn.example.com and app.googleapis.com and backup.server-one.net"
        val hosts = CandidateIndicators.hosts(text)
        assertTrue(hosts.contains("vpn.example.com"))
        assertTrue(hosts.contains("backup.server-one.net"))
        assertFalse(hosts.any { it.contains("googleapis") })
    }

    @Test
    fun `extracts valid ipv4 addresses only`() {
        val text = "remote 203.0.113.44 1194, bogus 999.999.999.999 here, also 10.0.0.1"
        val ips = CandidateIndicators.ips(text)
        assertTrue(ips.contains("203.0.113.44"))
        assertTrue(ips.contains("10.0.0.1"))
        assertFalse(ips.contains("999.999.999.999"))
    }

    @Test
    fun `detects known vpn protocol labels`() {
        val protocols = CandidateIndicators.protocols("This app supports OpenVPN and WireGuard and SlowDNS tunnelling")
        assertTrue(protocols.contains("OpenVPN"))
        assertTrue(protocols.contains("WireGuard"))
        assertTrue(protocols.contains("SlowDNS"))
    }
}

class RemoteConfigEngineTest {

    @Test
    fun `flags a server-list endpoint as a configuration reference`() {
        val text = "fetch from https://api.example.com/v1/getServers for the current list"
        val refs = RemoteConfigEngine.findReferences(text)
        assertTrue(refs.any { it.value.contains("getServers") })
    }

    @Test
    fun `does not flag an unrelated https link as a configuration reference`() {
        val text = "see https://example.com/privacy-policy for details"
        val refs = RemoteConfigEngine.findReferences(text)
        assertTrue(refs.isEmpty())
    }

    @Test
    fun `does not flag public suffix list registrar pages or unrelated json files`() {
        // Real noise seen from a scan: a bundled public-suffix/domain-validation resource lists
        // dozens of ccTLD registrar homepages, almost all ending in ".php", and an unrelated
        // ICANN reference document happens to end in ".json". Neither is this app's own config.
        val text = "http://www.nic.ci/index.php http://www.kenic.or.ke/index.php/en/ke-domains " +
            "https://www.icann.org/resources/registries/gtlds/v2/gtlds.json"
        val refs = RemoteConfigEngine.findReferences(text)
        assertTrue("bare .php/.json URLs with no config/server wording must not be flagged", refs.isEmpty())
    }
}

class DbEngineTest {

    @Test
    fun `recognises the sqlite file header`() {
        val header = "SQLite format 3\u0000".toByteArray(Charsets.US_ASCII) + ByteArray(16)
        assertTrue(DbEngine.looksLikeSqlite(header))
    }

    @Test
    fun `rejects data without the sqlite header`() {
        assertFalse(DbEngine.looksLikeSqlite("not a database".toByteArray()))
        assertFalse(DbEngine.looksLikeSqlite(ByteArray(4)))
    }
}

class PrintableStringEngineLimitTest {
    @Test
    fun `caps printable extraction for large binary assets`() {
        val bytes = ("vpn.example.com\u0000".repeat(2000)).toByteArray(Charsets.UTF_8)
        val extracted = PrintableStringEngine.extract(bytes, maxChars = 128)
        assertTrue(extracted.length <= 128)
        assertTrue(extracted.contains("vpn.example.com"))
    }
}
