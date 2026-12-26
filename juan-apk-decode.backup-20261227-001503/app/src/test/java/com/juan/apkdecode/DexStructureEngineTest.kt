package com.juan.apkdecode

import org.junit.Assert.*
import org.junit.Test

class DexStructureEngineTest {
    @Test fun rejectsNonDexInput() {
        assertNull(DexStructureEngine.analyze("not.dex", ByteArray(128)))
    }

    @Test fun acceptsMinimalWellFormedDexHeader() {
        val bytes = ByteArray(112)
        bytes[0] = 'd'.code.toByte(); bytes[1] = 'e'.code.toByte()
        bytes[2] = 'x'.code.toByte(); bytes[3] = '\n'.code.toByte()
        "039".toByteArray().copyInto(bytes, 4)
        // file_size and header_size; all ID tables are empty.
        for (i in 0..3) {
            bytes[32 + i] = (112 ushr (8 * i)).toByte()
            bytes[36 + i] = (112 ushr (8 * i)).toByte()
        }
        bytes[7] = 0
        val result = DexStructureEngine.analyze("classes.dex", bytes)
        assertNotNull(result)
        assertEquals("039", result!!.dexVersion)
        assertEquals(0, result.classCount)
        assertEquals(0, result.methodCount)
    }
}
