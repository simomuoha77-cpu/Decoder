package com.juan.apkdecode

/** The standard Internet checksum (RFC 1071): one's-complement sum of 16-bit words, folded
 *  and complemented. Used for both the IPv4 header checksum and the TCP/UDP checksum (the
 *  latter over a pseudo-header + segment). Pure arithmetic, independent of Android. */
object Checksum {
    fun compute(data: ByteArray, length: Int = data.size): Int {
        var sum = 0L
        var i = 0
        while (i + 1 < length) {
            sum += (((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        if (i < length) {
            sum += ((data[i].toInt() and 0xFF) shl 8).toLong()
        }
        while (sum shr 16 != 0L) {
            sum = (sum and 0xFFFFL) + (sum shr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }
}
