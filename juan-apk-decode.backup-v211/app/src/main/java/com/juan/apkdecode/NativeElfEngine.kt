package com.juan.apkdecode

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Evidence extracted from ELF headers and exported symbol tables; never loads or executes native code. */
data class NativeLibraryFinding(
    val entryName: String,
    val abi: String,
    val elfClass: String,
    val machine: String,
    val abiMismatch: Boolean,
    val jniOnLoad: Boolean,
    val jniExports: List<String>,
    val relevantExports: List<String>,
    val capabilities: List<String>
)

object NativeElfEngine {
    private const val ELF_MAGIC = 0x7f

    fun inspect(path: String, bytes: ByteArray): NativeLibraryFinding? {
        if (bytes.size < 52 || (bytes[0].toInt() and 0xff) != ELF_MAGIC ||
            bytes[1] != 'E'.code.toByte() || bytes[2] != 'L'.code.toByte() || bytes[3] != 'F'.code.toByte()) return null
        return try {
            val b = ByteBuffer.wrap(bytes).order(if (bytes[5].toInt() == 2) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN)
            val is64 = bytes[4].toInt() == 2
            if (!is64 && bytes[4].toInt() != 1) return null
            val machineId = u16(b, 18)
            val shoff = if (is64) b.getLong(40) else u32(b, 32)
            val shentsize = u16(b, if (is64) 58 else 46)
            val shnum = u16(b, if (is64) 60 else 48)
            val shstrndx = u16(b, if (is64) 62 else 50)
            if (shoff <= 0 || shentsize <= 0 || shnum <= 0 || shnum > 8192 || shstrndx >= shnum) return null
            fun section(index: Int): LongArray {
                val p = shoff + index.toLong() * shentsize
                if (p < 0 || p + shentsize > bytes.size) return longArrayOf()
                return if (is64) longArrayOf(u32(b, p.toInt()), u32(b, p.toInt()+4), b.getLong(p.toInt()+8), b.getLong(p.toInt()+24), b.getLong(p.toInt()+32), u32(b,p.toInt()+40))
                else longArrayOf(u32(b,p.toInt()), u32(b,p.toInt()+4), u32(b,p.toInt()+8), u32(b,p.toInt()+16), u32(b,p.toInt()+20), u32(b,p.toInt()+24))
            }
            val symbols = linkedSetOf<String>()
            for (i in 0 until shnum) {
                val s = section(i)
                if (s.size < 6 || s[1] !in listOf(2L, 11L)) continue // SHT_SYMTAB / SHT_DYNSYM
                val strIndex = s[5].toInt()
                if (strIndex !in 0 until shnum) continue
                val strSec = section(strIndex)
                if (strSec.size < 5) continue
                val strtab = slice(bytes, strSec[3], strSec[4])
                val symtab = slice(bytes, s[3], s[4])
                val entsize = if (is64) 24 else 16
                var off = 0
                while (off + entsize <= symtab.size) {
                    val nameOffset = ByteBuffer.wrap(symtab, off, 4).order(b.order()).int.toLong() and 0xffffffffL
                    if (nameOffset > 0 && nameOffset < strtab.size) {
                        val name = cString(strtab, nameOffset.toInt())
                        if (name.startsWith("Java_") || name == "JNI_OnLoad" ||
                            name.contains("decrypt", true) || name.contains("encrypt", true) ||
                            name.contains("ssh", true) || name.contains("vpn", true) ||
                            name.contains("tunnel", true) || name.contains("config", true) ||
                            name.contains("secret", true) || name.contains("openvpn", true)) {
                            if (name.isNotBlank()) symbols.add(name)
                        }
                    }
                    off += entsize
                }
            }
            val jni = symbols.filter { it.startsWith("Java_") }.sorted()
            val relevant = symbols.filter { it != "JNI_OnLoad" && !it.startsWith("Java_") }.sorted()
            val all = symbols.toList()
            val capabilities = linkedSetOf<String>()
            fun has(vararg terms: String) = all.any { n -> terms.any { n.contains(it, true) } }
            if (jni.isNotEmpty()) capabilities.add("JNI native interface")
            if (has("decrypt", "cipher", "AES")) capabilities.add("Encryption/decryption routines (symbol evidence only)")
            if (has("ssh")) capabilities.add("SSH-related native methods")
            if (has("openvpn", "ovpn")) capabilities.add("OpenVPN-related native methods")
            if (has("vpn", "tunnel")) capabilities.add("VPN/tunnel-related native methods")
            if (has("config", "profile", "serverlist", "vpnlist")) capabilities.add("Configuration/server-list related methods")
            val abi = path.substringAfter("lib/").substringBefore('/')
            val machine = when (machineId) { 3 -> "x86"; 40 -> "ARM"; 62 -> "x86_64"; 183 -> "AArch64"; else -> "ELF machine $machineId" }
            val expectedMachine = when (abi) { "arm64-v8a" -> "AArch64"; "armeabi-v7a" -> "ARM"; "x86" -> "x86"; "x86_64" -> "x86_64"; else -> machine }
            NativeLibraryFinding(path, abi, if (is64) "ELF64" else "ELF32", machine, machine != expectedMachine,
                "JNI_OnLoad" in all, jni.take(250), relevant.take(100), capabilities.toList())
        } catch (_: Exception) { null }
    }

    private fun slice(src: ByteArray, offset: Long, size: Long): ByteArray {
        if (offset < 0 || size < 0 || offset > src.size || size > src.size - offset || size > Int.MAX_VALUE) return ByteArray(0)
        return src.copyOfRange(offset.toInt(), (offset + size).toInt())
    }
    private fun cString(data: ByteArray, start: Int): String {
        var end = start
        while (end < data.size && data[end].toInt() != 0 && end - start < 2048) end++
        return String(data, start, end - start, Charsets.UTF_8)
    }
    private fun u16(b: ByteBuffer, p: Int) = b.getShort(p).toInt() and 0xffff
    private fun u32(b: ByteBuffer, p: Int) = b.getInt(p).toLong() and 0xffffffffL
}
