package com.juan.apkdecode

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers the "network/carrier picker" recognizer added in response to a real REG Tunnel VPN
 * screenshot showing a named list of networks (e.g. "kenya AIRTEL Free Net" with a flag emoji),
 * distinct from — and never conflated with — a confirmed/partial VPN server profile. A
 * NetworkLabel never requires or implies a recovered host/port.
 */
class NetworkLabelFinderTest {
    @Test fun extractsNamedNetworkEntriesWithNameAndFlag() {
        val root = JSONObject(
            """{"networks":[
                {"Name":"kenya AIRTEL Free Net","Flag":"\uD83C\uDDF0\uD83C\uDDEA"},
                {"Name":"South Africa Vodacom free","Flag":"\uD83C\uDDFF\uD83C\uDDE6"}
            ]}"""
        )
        val found = linkedMapOf<String, RecoveredNetworkLabel>()
        NetworkLabelFinder.walk(root, "fixture.json", found)
        assertEquals(2, found.size)
        val names = found.values.map { it.name }.toSet()
        assertTrue(names.contains("kenya AIRTEL Free Net"))
        assertTrue(names.contains("South Africa Vodacom free"))
        found.values.forEach { assertEquals("fixture.json", it.sourceHint) }
    }

    @Test fun ignoresObjectsMissingEitherNameOrFlag() {
        val root = JSONObject(
            """{"items":[
                {"Name":"only a name, no flag field"},
                {"Flag":"\uD83C\uDDF0\uD83C\uDDEA"},
                {"Label":"something else", "Icon":"not-a-flag-key"}
            ]}"""
        )
        val found = linkedMapOf<String, RecoveredNetworkLabel>()
        NetworkLabelFinder.walk(root, "fixture.json", found)
        assertTrue(found.isEmpty())
    }

    @Test fun doesNotRequireOrFabricateAHostOrPort() {
        val root = JSONObject("""{"Name":"GhanaMTN Free","Flag":"\uD83C\uDDEC\uD83C\uDDED"}""")
        val found = linkedMapOf<String, RecoveredNetworkLabel>()
        NetworkLabelFinder.walk(root, "fixture.json", found)
        val label = found.values.single()
        assertEquals("GhanaMTN Free", label.name)
        assertEquals("\uD83C\uDDEC\uD83C\uDDED", label.flag)
        // No host/port concept exists on RecoveredNetworkLabel at all — this is a name-only category.
    }

    @Test fun blankNameIsNotRecorded() {
        val root = JSONObject("""{"Name":"   ","Flag":"\uD83C\uDDF0\uD83C\uDDEA"}""")
        val found = linkedMapOf<String, RecoveredNetworkLabel>()
        NetworkLabelFinder.walk(root, "fixture.json", found)
        assertTrue(found.isEmpty())
    }

    @Test fun findsNestedNetworkEntriesInsideUnrelatedWrapperObjects() {
        val root = JSONObject(
            """{"config":{"version":1,"data":{"networkList":[{"Name":"Trinidad B-Mobile Free","Flag":"\uD83C\uDDF9\uD83C\uDDF9"}]}}}"""
        )
        val found = linkedMapOf<String, RecoveredNetworkLabel>()
        NetworkLabelFinder.walk(root, "fixture.json", found)
        assertEquals(1, found.size)
        assertEquals("Trinidad B-Mobile Free", found.values.single().name)
    }

    @Test fun duplicateEntriesAreDeduplicated() {
        val root = JSONObject(
            """{"a":[{"Name":"Dup Net","Flag":"\uD83C\uDDF0\uD83C\uDDEA"}],"b":[{"Name":"Dup Net","Flag":"\uD83C\uDDF0\uD83C\uDDEA"}]}"""
        )
        val found = linkedMapOf<String, RecoveredNetworkLabel>()
        NetworkLabelFinder.walk(root.getJSONArray("a"), "fixture.json", found)
        NetworkLabelFinder.walk(root.getJSONArray("b"), "fixture.json", found)
        assertEquals(1, found.size)
    }
}
