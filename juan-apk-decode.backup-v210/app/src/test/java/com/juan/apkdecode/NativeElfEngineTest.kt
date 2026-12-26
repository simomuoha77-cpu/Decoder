package com.juan.apkdecode

import org.junit.Assert.assertNull
import org.junit.Test

class NativeElfEngineTest {
    @Test fun rejectsNonElfBytes() {
        assertNull(NativeElfEngine.inspect("lib/arm64-v8a/libsample.so", ByteArray(128)))
    }

    @Test fun rejectsTruncatedElfHeader() {
        val bytes = byteArrayOf(0x7f, 0x45, 0x4c, 0x46, 2, 1)
        assertNull(NativeElfEngine.inspect("lib/arm64-v8a/libsample.so", bytes))
    }
}
