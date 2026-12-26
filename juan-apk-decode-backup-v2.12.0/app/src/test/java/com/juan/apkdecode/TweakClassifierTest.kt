package com.juan.apkdecode

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TweakClassifierTest {
    @Test fun extractsNamedPayloadTweakSeparatelyFromServerProfiles() {
        val root = JSONObject("""{"Tweaks":[{"Name":"Kenya Safaricom Unlimited","Payload":"CONNECT [host] [port] HTTP/1.1\r\n","SNI":"example.test"}]}""")
        val found = linkedMapOf<String, RecoveredTweak>()
        TweakClassifier.walk(root, "fixture.json", found)
        assertEquals(1, found.size)
        val tweak = found.values.single()
        assertEquals("Kenya Safaricom Unlimited", tweak.fields.getString("Name"))
        assertTrue(tweak.fields.has("Payload"))
        assertEquals("fixture.json", tweak.sourceHint)
    }

    @Test fun ignoresOrdinaryNamedObjectsWithoutTweakFields() {
        val root = JSONObject("""{"items":[{"Name":"ordinary item","description":"hello"}]}""")
        val found = linkedMapOf<String, RecoveredTweak>()
        TweakClassifier.walk(root, "fixture.json", found)
        assertTrue(found.isEmpty())
    }
}
