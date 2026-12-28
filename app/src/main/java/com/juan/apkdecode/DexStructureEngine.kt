package com.juan.apkdecode

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Structural DEX metadata recovered from tables and class_data; this is not a full decompiler. */
data class DexMethodFinding(
    val owner: String,
    val name: String,
    val prototype: String,
    val accessFlags: Int,
    val codeOffset: Long
) {
    val isNative: Boolean get() = accessFlags and 0x100 != 0
    val isStatic: Boolean get() = accessFlags and 0x8 != 0
    val isAbstract: Boolean get() = accessFlags and 0x400 != 0
}

data class DexClassFinding(val descriptor: String, val accessFlags: Int, val methodCount: Int)
private data class DexMethodId(val owner: String, val name: String, val proto: String)
private data class DexFieldId(val owner: String, val name: String, val type: String)

data class DexCodeEvidence(
    val owner: String,
    val methodName: String,
    val stringReferences: List<String>,
    val methodCalls: List<String>,
    val fieldReferences: List<String>,
    val featureLabels: List<String>
)

data class DexFileAnalysis(
    val entryName: String,
    val dexVersion: String,
    val checksum: Long,
    val stringCount: Int,
    val classCount: Int,
    val methodCount: Int,
    val nativeMethodCount: Int,
    val classes: List<DexClassFinding>,
    val methods: List<DexMethodFinding>,
    val codeEvidence: List<DexCodeEvidence>,
    val protocolEvidence: List<String>,
    val warnings: List<String>
)

/** Bounds-checked, read-only parser for the standard DEX header/string/type/proto/method/class_data tables. */
object DexStructureEngine {
    private const val MAX_IDS = 1_000_000
    private const val MAX_RETAINED_CLASSES = 500
    private const val MAX_RETAINED_METHODS = 2_000
    private const val MAX_RETAINED_NATIVE_METHODS = 1_000
    private const val MAX_CODE_ITEMS_INSPECTED = 750
    private val protocolRules = linkedMapOf(
        "SSH" to Regex("ssh|jsch|openssh", RegexOption.IGNORE_CASE),
        "OpenVPN" to Regex("openvpn|ovpn|tunbuilder", RegexOption.IGNORE_CASE),
        "V2Ray / VMess / VLESS" to Regex("v2ray|vmess|vless|xray", RegexOption.IGNORE_CASE),
        "WebSocket" to Regex("websocket|\\bws\\b|okhttp3\\.websocket", RegexOption.IGNORE_CASE),
        "TLS / SSL" to Regex("ssl|tls| SSLSocket|SSLEngine", RegexOption.IGNORE_CASE),
        "UDP" to Regex("\\budp\\b|DatagramSocket|DatagramPacket", RegexOption.IGNORE_CASE),
        "WireGuard" to Regex("wireguard|wg-go", RegexOption.IGNORE_CASE),
        "Shadowsocks" to Regex("shadowsocks|ss-local", RegexOption.IGNORE_CASE),
        "DNS tunnel" to Regex("slowdns|dnstt|dns\\s*tunnel", RegexOption.IGNORE_CASE)
    )

    fun analyze(entryName: String, data: ByteArray): DexFileAnalysis? {
        if (data.size < 112 || data[0] != 'd'.code.toByte() || data[1] != 'e'.code.toByte() ||
            data[2] != 'x'.code.toByte() || data[3] != '\n'.code.toByte() || data[7] != 0.toByte()) return null
        return try {
            val b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
            fun u16(p: Int): Int { requireRange(p, 2, data.size); return b.getShort(p).toInt() and 0xffff }
            fun u32(p: Int): Long { requireRange(p, 4, data.size); return b.getInt(p).toLong() and 0xffffffffL }
            fun intCount(p: Int): Int = u32(p).also { require(it <= MAX_IDS.toLong()); require(it <= Int.MAX_VALUE.toLong()) }.toInt()
            val fileSize = u32(32).toInt()
            require(fileSize in 112..data.size)
            val version = String(data, 4, 3, Charsets.US_ASCII)
            val checksum = u32(8)
            val stringSize = intCount(56); val stringOff = u32(60).toInt()
            val typeSize = intCount(64); val typeOff = u32(68).toInt()
            val protoSize = intCount(72); val protoOff = u32(76).toInt()
            val fieldSize = intCount(80); val fieldOff = u32(84).toInt()
            val methodSize = intCount(88); val methodOff = u32(92).toInt()
            val classSize = intCount(96); val classOff = u32(100).toInt()
            requireRange(stringOff, stringSize.toLong() * 4, fileSize)
            requireRange(typeOff, typeSize.toLong() * 4, fileSize)
            requireRange(protoOff, protoSize.toLong() * 12, fileSize)
            requireRange(fieldOff, fieldSize.toLong() * 8, fileSize)
            requireRange(methodOff, methodSize.toLong() * 8, fileSize)
            requireRange(classOff, classSize.toLong() * 32, fileSize)

            val strings = Array(stringSize) { i -> readDexString(data, u32(stringOff + i * 4).toInt(), fileSize) }
            val types = Array(typeSize) { i -> strings.getOrElse(u32(typeOff + i * 4).toInt()) { "?" } }
            val protos = Array(protoSize) { i ->
                val p = protoOff + i * 12
                val returnType = types.getOrElse(u32(p + 4).toInt()) { "?" }
                val paramsOff = u32(p + 8).toInt()
                val params = if (paramsOff == 0) "" else {
                    requireRange(paramsOff, 4, fileSize)
                    val count = u32(paramsOff).toInt().coerceAtMost(10000)
                    requireRange(paramsOff + 4, count.toLong() * 2, fileSize)
                    (0 until count).joinToString("") { n -> types.getOrElse(u16(paramsOff + 4 + n * 2)) { "?" } }
                }
                "($params)$returnType"
            }
            val fieldIds = Array(fieldSize) { i ->
                val p = fieldOff + i * 8
                val classIdx = u16(p); val typeIdx = u16(p + 2); val nameIdx = u32(p + 4).toInt()
                DexFieldId(types.getOrElse(classIdx) { "?" }, strings.getOrElse(nameIdx) { "?" }, types.getOrElse(typeIdx) { "?" })
            }
            val methodIds = Array(methodSize) { i ->
                val p = methodOff + i * 8
                val classIdx = u16(p); val protoIdx = u16(p + 2); val nameIdx = u32(p + 4).toInt()
                DexMethodId(types.getOrElse(classIdx) { "?" }, strings.getOrElse(nameIdx) { "?" }, protos.getOrElse(protoIdx) { "(?)?" })
            }
            val classes = mutableListOf<DexClassFinding>()
            val methods = mutableListOf<DexMethodFinding>()
            val codeEvidence = mutableListOf<DexCodeEvidence>()
            val warnings = mutableListOf<String>()
            var totalMethods = 0
            var nativeCount = 0
            var codeItemsInspected = 0
            for (i in 0 until classSize) {
                val p = classOff + i * 32
                val classIdx = u32(p).toInt(); val access = u32(p + 4).toInt(); val classDataOff = u32(p + 24).toInt()
                val owner = types.getOrElse(classIdx) { "?" }
                var localCount = 0
                if (classDataOff != 0) {
                    requireRange(classDataOff, 1, fileSize)
                    var cursor = classDataOff
                    fun readUleb(): Int {
                        var result = 0; var shift = 0
                        while (shift < 35) {
                            requireRange(cursor, 1, fileSize)
                            val value = data[cursor++].toInt() and 0xff
                            result = result or ((value and 0x7f) shl shift)
                            if (value and 0x80 == 0) return result
                            shift += 7
                        }
                        error("Invalid ULEB128")
                    }
                    val staticFields = readUleb(); val instanceFields = readUleb()
                    val directMethods = readUleb(); val virtualMethods = readUleb()
                    require(staticFields + instanceFields <= MAX_IDS && directMethods + virtualMethods <= MAX_IDS)
                    repeat(staticFields + instanceFields) { readUleb(); readUleb() }
                    fun readEncodedMethods(count: Int) {
                        var methodIndex = 0
                        repeat(count) {
                            methodIndex += readUleb() // index deltas reset for direct and virtual lists
                            val flags = readUleb()
                            val codeOff = readUleb().toLong()
                            val id = methodIds.getOrNull(methodIndex) ?: error("Method index out of range")
                            localCount++; totalMethods++
                            if (flags and 0x100 != 0) nativeCount++
                            val finding = DexMethodFinding(id.owner, id.name, id.proto, flags, codeOff)
                            if (codeOff > 0 && codeItemsInspected < MAX_CODE_ITEMS_INSPECTED) {
                                codeItemsInspected++
                                inspectCodeItem(data, fileSize, codeOff, id.owner, id.name, strings, fieldIds, methodIds)
                                    ?.let { if (codeEvidence.size < 1000) codeEvidence.add(it) }
                            }
                            if (methods.size < MAX_RETAINED_METHODS ||
                                (finding.isNative && methods.count { it.isNative } < MAX_RETAINED_NATIVE_METHODS)) methods.add(finding)
                        }
                    }
                    readEncodedMethods(directMethods)
                    readEncodedMethods(virtualMethods)
                }
                if (classes.size < MAX_RETAINED_CLASSES) classes.add(DexClassFinding(owner, access, localCount))
            }
            val evidenceText = buildString {
                classes.forEach { append(it.descriptor).append('\n') }
                methods.forEach { append(it.owner).append(' ').append(it.name).append(' ').append(it.prototype).append('\n') }
                strings.forEach { append(it).append('\n') }
            }
            val evidence = protocolRules.filterValues { it.containsMatchIn(evidenceText) }.keys.toList()
            if (classSize > MAX_RETAINED_CLASSES) warnings.add("Only the first $MAX_RETAINED_CLASSES class records are retained in the report.")
            if (totalMethods > MAX_RETAINED_METHODS) warnings.add("Only the first $MAX_RETAINED_METHODS method records are retained in the report.")
            if (codeItemsInspected >= MAX_CODE_ITEMS_INSPECTED) warnings.add("Method-body reference scanning stopped at the $MAX_CODE_ITEMS_INSPECTED code-item safety limit.")
            DexFileAnalysis(entryName, version, checksum, stringSize, classSize, totalMethods, nativeCount,
                classes, methods, codeEvidence, evidence, warnings)
        } catch (_: Exception) { null }
    }

    /** Parses selected DEX code-item references; it does not decompile or execute instructions. */
    private fun inspectCodeItem(
        data: ByteArray,
        limit: Int,
        codeOffset: Long,
        owner: String,
        methodName: String,
        strings: Array<String>,
        fieldIds: Array<DexFieldId>,
        methodIds: Array<DexMethodId>
    ): DexCodeEvidence? {
        return runCatching {
            val offset = codeOffset.toInt()
            requireRange(offset, 16, limit)
            val b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
            val instructionCount = b.getInt(offset + 12).toLong() and 0xffffffffL
            require(instructionCount in 1..40_000)
            val instructionBytes = instructionCount * 2
            requireRange(offset + 16, instructionBytes, limit)
            val stringRefs = linkedSetOf<String>()
            val calls = linkedSetOf<String>()
            val fields = linkedSetOf<String>()
            var pc = 0L
            while (pc < instructionCount) {
                val p = offset + 16 + (pc * 2).toInt()
                val first = b.getShort(p).toInt() and 0xffff
                val opcode = first and 0xff
                // const-string and const-string/jumbo
                if (opcode == 0x1a && pc + 1 < instructionCount) {
                    val index = b.getShort(p + 2).toInt() and 0xffff
                    strings.getOrNull(index)?.let { value -> if (isRelevantCodeString(value)) stringRefs.add(value.take(240)) }
                } else if (opcode == 0x1b && pc + 2 < instructionCount) {
                    val low = b.getShort(p + 2).toInt() and 0xffff
                    val high = b.getShort(p + 4).toInt() and 0xffff
                    val index = low or (high shl 16)
                    strings.getOrNull(index)?.let { value -> if (isRelevantCodeString(value)) stringRefs.add(value.take(240)) }
                }
                // invoke-kind, invoke-kind/range and newer polymorphic/custom invoke forms.
                val methodIndex = when (opcode) {
                    in 0x6e..0x72, in 0x74..0x78, 0xfa, 0xfb -> if (pc + 1 < instructionCount) b.getShort(p + 2).toInt() and 0xffff else -1
                    else -> -1
                }
                if (methodIndex >= 0) {
                    methodIds.getOrNull(methodIndex)?.let { ref ->
                        if (ref.owner.isNotBlank() && ref.name.isNotBlank()) calls.add("${ref.owner}->${ref.name}")
                    }
                }
                if (opcode in 0x52..0x6d && pc + 1 < instructionCount) {
                    val fieldIndex = b.getShort(p + 2).toInt() and 0xffff
                    fieldIds.getOrNull(fieldIndex)?.let { ref ->
                        if (ref.owner.isNotBlank() && ref.name.isNotBlank()) fields.add("${ref.owner}->${ref.name}:${ref.type}")
                    }
                }
                val width = instructionWidth(b, p, opcode, first, instructionCount - pc)
                if (width <= 0) break
                pc += width
            }
            val evidenceText = (stringRefs + calls + fields).joinToString(" ").lowercase()
            val features = linkedSetOf<String>()
            if (listOf("base64", "base64decoder").any { evidenceText.contains(it) }) features.add("Base64 decoding reference")
            if (listOf("cipher", "decrypt", "encrypt", "aes", "secretkey").any { evidenceText.contains(it) }) features.add("Cryptography reference")
            if (listOf("json", "gson", "moshi", "jackson").any { evidenceText.contains(it) }) features.add("JSON parsing/serialization reference")
            if (listOf("http", "https", "url", "socket", "okhttp", "retrofit").any { evidenceText.contains(it) }) features.add("Network/endpoint reference")
            if (listOf("config", "profile", "server", "payload", "tunnel").any { evidenceText.contains(it) }) features.add("Configuration-handling reference")
            if (stringRefs.isEmpty() && calls.isEmpty() && fields.isEmpty()) null
            else DexCodeEvidence(owner, methodName, stringRefs.take(40), calls.take(60), fields.take(60), features.toList())
        }.getOrNull()
    }

    private fun isRelevantCodeString(value: String): Boolean {
        val lower = value.lowercase()
        return listOf("http", "https", "server", "config", "profile", "base64", "cipher", "decrypt", "encrypt", "payload", "vless", "vmess", "ssh", "openvpn", "sni", "websocket", "uuid", "dns", "tunnel").any { lower.contains(it) }
    }

    /** DEX instruction sizes in 16-bit code units, including switch/array payload pseudo-opcodes. */
    private fun instructionWidth(b: ByteBuffer, byteOffset: Int, opcode: Int, first: Int, remaining: Long): Long {
        fun u16(at: Int) = b.getShort(at).toInt() and 0xffff
        if (opcode == 0x00) {
            return when (first ushr 8) {
                0x01 -> if (remaining >= 2) 4L + u16(byteOffset + 2).toLong() * 2 else 1L
                0x02 -> if (remaining >= 2) 2L + u16(byteOffset + 2).toLong() * 4 else 1L
                0x03 -> {
                    if (remaining < 4) 1L else {
                        val elementWidth = u16(byteOffset + 2)
                        val size = (u16(byteOffset + 4).toLong() or (u16(byteOffset + 6).toLong() shl 16))
                        4L + (size * elementWidth + 1L) / 2L
                    }
                }
                else -> 1L
            }
        }
        val width = when (opcode) {
            0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1a, 0x1c, 0x1f, 0x20, 0x22, 0x23,
            0x29, in 0x2d..0x3d, in 0x44..0x6d, in 0x90..0xaf, in 0xd0..0xe2, 0xfe, 0xff -> 2L
            0x03, 0x06, 0x09, 0x14, 0x17, 0x1b, 0x24, 0x25, 0x26, 0x2a, 0x2b, 0x2c,
            in 0x6e..0x72, in 0x74..0x78, in 0xfc..0xfd -> 3L
            0x18 -> 5L
            0xfa, 0xfb -> 4L
            else -> 1L
        }
        return if (width <= remaining) width else remaining
    }

    private fun readDexString(data: ByteArray, offset: Int, limit: Int): String {
        requireRange(offset, 1, limit)
        var cursor = offset
        var shift = 0
        while (shift < 35) {
            requireRange(cursor, 1, limit)
            val v = data[cursor++].toInt() and 0xff
            if (v and 0x80 == 0) break
            shift += 7
        }
        val start = cursor
        while (cursor < limit && data[cursor] != 0.toByte() && cursor - start < 65536) cursor++
        require(cursor < limit)
        return String(data, start, cursor - start, Charsets.UTF_8)
    }

    private fun requireRange(offset: Int, length: Long, limit: Int) {
        require(offset >= 0 && length >= 0 && offset.toLong() + length <= limit.toLong()) { "DEX offset out of range" }
    }
}
