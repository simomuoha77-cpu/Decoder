package com.juan.apkdecode

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class AutoDecodeBotTest {

    @Test fun decryptsExplicitAesEnvelopeOnlyWhenKeyAndIvArePresent() {
        val key = ByteArray(16) { (it + 1).toByte() }
        val iv = ByteArray(16) { (it + 21).toByte() }
        val plaintext = """{"ServerIPHost":"vpn.example.net","ServerProtocol":"OPENVPN"}"""
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        val encrypted = cipher.doFinal(plaintext.toByteArray())
        fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val envelope = """{"algorithm":"AES/CBC/PKCS5Padding","key":"${hex(key)}","iv":"${hex(iv)}","ciphertext":"${hex(encrypted)}"}"""
        val results = AutoDecodeBot.expand(envelope)
        assertTrue(results.any {
            it.method == "AES decrypt (embedded key)" && it.text.contains("vpn.example.net")
        })
    }

    @Test fun extractsBoundedTextFromRawZipPayload() {
        val archive = ByteArrayOutputStream()
        ZipOutputStream(archive).use { zip ->
            zip.putNextEntry(ZipEntry("profiles/server.json"))
            zip.write("""{"ServerIPHost":"vpn.example.net","ServerProtocol":"VLESS"}""".toByteArray())
            zip.closeEntry()
        }
        val binaryText = String(archive.toByteArray(), Charsets.ISO_8859_1)
        val results = AutoDecodeBot.expand(binaryText)
        assertTrue(results.any {
            it.method.startsWith("ZIP entry:") && it.text.contains("ServerIPHost")
        })
    }
}
