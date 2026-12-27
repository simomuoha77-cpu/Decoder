package com.juan.apkdecode

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random

/**
 * EXPERIMENTAL - live connection capture for exactly one app the person chooses, scoped with
 * VpnService.Builder.addAllowedApplication so every other app and the rest of the device keeps
 * its normal network connection untouched.
 *
 * What this does and does not do (read this before relying on it):
 * - It never installs, runs, or modifies any app. It is a passive observer of packets the
 *   target app itself already chose to send, after the person starts capture and opens that
 *   app themselves - nothing happens automatically.
 * - For every TCP and UDP packet the target app sends, it logs the real destination IP and
 *   port straight from the packet header. This part needs no reply from us and cannot fail
 *   from anything this class gets wrong elsewhere.
 * - For UDP port 53 (DNS), it additionally reads the plaintext query name being resolved.
 * - For TCP, it completes just enough of a fake TCP handshake (replying with our own SYN-ACK,
 *   then ACKing data as it arrives) so the app's own TLS stack proceeds far enough to send its
 *   ClientHello, from which the real server hostname (SNI) is read in plaintext before any
 *   encryption begins. It never attempts to decrypt anything past that point, and it does not
 *   relay the connection anywhere real - once the SNI is captured (or a size cap is hit with
 *   none found), it sends a TCP RST and the flow ends.
 * - Direct, important consequence of the point above: while capture is running, the target
 *   app's own connections will NOT actually succeed. It will see timeouts or "no connection"
 *   for as long as capture is active. That's expected, not a bug - stopping capture restores
 *   its normal connectivity immediately (VpnService tears the tunnel down on stop).
 * - It never attempts to decrypt TLS, never bypasses certificate pinning, and never sends any
 *   captured data anywhere except this device's own local JUAN APK DECODE storage.
 *
 * This is the least-verifiable code in the whole project: raw IPv4/TCP packet construction and
 * checksums, built and reviewed without an Android device or compiler available. Every packet
 * handling step is wrapped so a bug here can only skip that one packet, never crash the service
 * or stop the one thing guaranteed to work - logging the destination IP:port itself.
 */
class CaptureVpnService : VpnService() {

    companion object {
        const val EXTRA_TARGET_PACKAGE = "target_package"
        const val ACTION_STOP = "com.juan.apkdecode.CAPTURE_STOP"

        private const val MAX_EVENTS = 1000
        private const val MAX_FLOWS = 256
        private const val MAX_FLOW_BUFFER_BYTES = 8192
        private const val MTU = 1500
        private const val TUN_ADDRESS = "10.111.222.1"
        private const val FLOW_IDLE_TIMEOUT_MS = 60_000L

        // Shared with MainActivity so the UI can show results live and after the service stops.
        val events = java.util.Collections.synchronizedList(mutableListOf<CapturedEvent>())
        val running = AtomicBoolean(false)
        var targetPackageName: String? = null
            private set

        fun diagnosticLogFile(context: android.content.Context): File =
            File(context.filesDir, "capture_diagnostic.log")

        fun clearResults() {
            events.clear()
        }
    }

    private var tunFd: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private val stopRequested = AtomicBoolean(false)
    private val flows = ConcurrentHashMap<String, TcpFlowState>()
    private var diagWriter: PrintWriter? = null

    private class TcpFlowState(
        val destIp: String,
        val destPort: Int,
        var ourSeq: Long,          // our next sequence number to send (fixed after SYN-ACK)
        var expectedClientSeq: Long, // next client sequence number we expect
        var established: Boolean = false,
        var done: Boolean = false,
        val buffer: java.io.ByteArrayOutputStream = java.io.ByteArrayOutputStream(),
        var lastSeenMs: Long = System.currentTimeMillis()
    )

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopCapture()
            return START_NOT_STICKY
        }
        val pkg = intent?.getStringExtra(EXTRA_TARGET_PACKAGE)
        if (pkg.isNullOrBlank()) {
            stopSelf()
            return START_NOT_STICKY
        }
        startCapture(pkg)
        return START_STICKY
    }

    private fun log(line: String) {
        try {
            if (diagWriter == null) {
                diagWriter = PrintWriter(FileOutputStream(diagnosticLogFile(this), true), true)
            }
            diagWriter?.println("${System.currentTimeMillis()} $line")
        } catch (_: Throwable) {
            // Diagnostic logging must never be the thing that crashes capture.
        }
    }

    private fun startCapture(pkg: String) {
        try {
            clearResults()
            targetPackageName = pkg
            val builder = Builder()
                .setSession("JUAN APK DECODE capture")
                .setMtu(MTU)
                .addAddress(TUN_ADDRESS, 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("8.8.8.8")
            try {
                builder.addAllowedApplication(pkg)
            } catch (t: Throwable) {
                log("addAllowedApplication failed for $pkg: $t - aborting, refusing to capture every app's traffic")
                stopSelf()
                return
            }
            tunFd = builder.establish()
            if (tunFd == null) {
                log("establish() returned null - VPN permission likely not granted")
                stopSelf()
                return
            }
            stopRequested.set(false)
            running.set(true)
            log("capture started for $pkg")
            readerThread = Thread { readLoop() }.also { it.isDaemon = true; it.start() }
        } catch (t: Throwable) {
            log("startCapture failed: ${t.javaClass.name}: ${t.message}")
            stopSelf()
        }
    }

    private fun stopCapture() {
        stopRequested.set(true)
        running.set(false)
        try { tunFd?.close() } catch (_: Throwable) {}
        tunFd = null
        flows.clear()
        log("capture stopped")
        try { diagWriter?.close() } catch (_: Throwable) {}
        diagWriter = null
        stopSelf()
    }

    override fun onDestroy() {
        stopRequested.set(true)
        running.set(false)
        try { tunFd?.close() } catch (_: Throwable) {}
        super.onDestroy()
    }

    override fun onRevoke() {
        stopCapture()
        super.onRevoke()
    }

    private fun addEvent(e: CapturedEvent) {
        synchronized(events) {
            if (events.size < MAX_EVENTS) events.add(e)
        }
    }

    private fun readLoop() {
        val fd = tunFd ?: return
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buf = ByteArray(MTU + 64)
        var lastCleanup = System.currentTimeMillis()
        while (!stopRequested.get()) {
            try {
                val n = input.read(buf)
                if (n <= 0) continue
                handlePacket(buf, n, output)
                val now = System.currentTimeMillis()
                if (now - lastCleanup > 15_000) {
                    cleanupStaleFlows(now)
                    lastCleanup = now
                }
            } catch (t: Throwable) {
                if (!stopRequested.get()) log("readLoop packet error (skipped): ${t.javaClass.name}: ${t.message}")
                if (stopRequested.get()) break
            }
        }
        try { input.close() } catch (_: Throwable) {}
        try { output.close() } catch (_: Throwable) {}
    }

    private fun cleanupStaleFlows(now: Long) {
        val it = flows.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (e.value.done || now - e.value.lastSeenMs > FLOW_IDLE_TIMEOUT_MS) it.remove()
        }
    }

    // ---- IPv4 packet handling -------------------------------------------------------------

    private fun handlePacket(buf: ByteArray, len: Int, output: FileOutputStream) {
        if (len < 20) return
        val versionIhl = buf[0].toInt() and 0xFF
        val version = versionIhl shr 4
        if (version != 4) return // IPv6 and anything else: out of scope for this pass
        val ihl = (versionIhl and 0x0F) * 4
        if (ihl < 20 || len < ihl + 8) return
        val protocol = buf[9].toInt() and 0xFF
        val srcIp = ipToString(buf, 12)
        val dstIp = ipToString(buf, 16)

        when (protocol) {
            17 -> handleUdp(buf, ihl, len, srcIp, dstIp)
            6 -> handleTcp(buf, ihl, len, srcIp, dstIp, output)
            else -> { /* not a transport we inspect */ }
        }
    }

    private fun ipToString(buf: ByteArray, off: Int): String =
        "${buf[off].toInt() and 0xFF}.${buf[off + 1].toInt() and 0xFF}.${buf[off + 2].toInt() and 0xFF}.${buf[off + 3].toInt() and 0xFF}"

    private fun handleUdp(buf: ByteArray, ihl: Int, len: Int, srcIp: String, dstIp: String) {
        if (len < ihl + 8) return
        val srcPort = u16(buf, ihl)
        val dstPort = u16(buf, ihl + 2)
        val udpLen = u16(buf, ihl + 4)
        val payloadOff = ihl + 8
        val payloadLen = minOf(udpLen - 8, len - payloadOff).coerceAtLeast(0)
        var dnsName: String? = null
        if (dstPort == 53 && payloadLen > 0) {
            try {
                dnsName = DnsQueryParser.extractQueryName(buf, payloadOff, payloadLen)
            } catch (t: Throwable) {
                log("DNS parse error (destination still logged): $t")
            }
        }
        addEvent(CapturedEvent("UDP", dstIp, dstPort, dnsQueryName = dnsName,
            note = "no reply sent; this exposes the destination only"))
    }

    /** Renders captured plaintext bytes as readable text - this is the actual tweak content
     *  (an HTTP CONNECT request, a custom Host header, an injection payload) when the app did
     *  not use TLS for this connection. Non-printable bytes become '.', never dropped, so the
     *  real byte layout (including deliberate placeholders like "[crlf]") stays visible. */
    private fun printablePreview(bytes: ByteArray): String? {
        val cap = minOf(bytes.size, 2000)
        if (cap == 0) return null
        val sb = StringBuilder(cap)
        var printableCount = 0
        for (i in 0 until cap) {
            val b = bytes[i].toInt() and 0xFF
            if (b == '\r'.code || b == '\n'.code) { sb.append(if (b == '\n'.code) "\\n" else "\\r") }
            else if (b in 0x20..0x7E) { sb.append(b.toChar()); printableCount++ }
            else sb.append('.')
        }
        // If almost nothing in here is printable, this is binary data (TLS application data
        // under an unrecognized record type, raw encrypted bytes, etc.) - not a real tweak.
        if (printableCount < cap / 4) return null
        return sb.toString()
    }

    private fun u16(buf: ByteArray, i: Int): Int = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
    private fun u32(buf: ByteArray, i: Int): Long =
        (((buf[i].toLong() and 0xFF) shl 24) or ((buf[i + 1].toLong() and 0xFF) shl 16) or
         ((buf[i + 2].toLong() and 0xFF) shl 8) or (buf[i + 3].toLong() and 0xFF))

    private fun handleTcp(buf: ByteArray, ihl: Int, len: Int, srcIp: String, dstIp: String, output: FileOutputStream) {
        if (len < ihl + 20) return
        val srcPort = u16(buf, ihl)
        val dstPort = u16(buf, ihl + 2)
        val seq = u32(buf, ihl + 4)
        val ack = u32(buf, ihl + 8)
        val dataOffset = ((buf[ihl + 12].toInt() and 0xFF) shr 4) * 4
        val flagsByte = buf[ihl + 13].toInt() and 0xFF
        val fSyn = flagsByte and 0x02 != 0
        val fAck = flagsByte and 0x10 != 0
        val fFin = flagsByte and 0x01 != 0
        val fRst = flagsByte and 0x04 != 0
        val payloadOff = ihl + dataOffset
        val payloadLen = (len - payloadOff).coerceAtLeast(0)

        val key = "$srcPort|$dstIp|$dstPort"

        if (fSyn && !fAck) {
            // New connection attempt - log the destination immediately and unconditionally,
            // before anything that could go wrong in the handshake logic below.
            addEvent(CapturedEvent("TCP", dstIp, dstPort,
                note = "connection attempt seen; capture will not let it actually connect"))
            if (flows.size < MAX_FLOWS) {
                val ourIsn = Random.nextLong(0, 0xFFFFFFFFL)
                // The SYN itself consumes one sequence number, so anything we send AFTER the
                // SYN-ACK (plain ACKs, the closing RST) must use ourIsn+1, not ourIsn - stored
                // here; the SYN-ACK packet below still correctly uses the raw ISN itself.
                flows[key] = TcpFlowState(dstIp, dstPort, ourIsn + 1, seq + 1)
                try {
                    sendTcp(output, srcIp, dstIp, dstPort, srcPort, ourIsn, seq + 1,
                        synFlag = true, ackFlag = true, rstFlag = false, payload = ByteArray(0))
                } catch (t: Throwable) {
                    log("SYN-ACK send failed for $key: $t")
                }
            }
            return
        }

        val flow = flows[key] ?: return
        flow.lastSeenMs = System.currentTimeMillis()

        if (fRst) { flow.done = true; flows.remove(key); return }

        if (fFin) {
            try {
                sendTcp(output, srcIp, dstIp, dstPort, srcPort, flow.ourSeq, seq + 1,
                    synFlag = false, ackFlag = true, rstFlag = true, payload = ByteArray(0))
            } catch (_: Throwable) {}
            flow.done = true; flows.remove(key); return
        }

        if (!flow.established) {
            // This should be the final ACK of the 3-way handshake.
            flow.established = true
        }

        if (payloadLen > 0 && payloadOff + payloadLen <= len) {
            if (flow.buffer.size() < MAX_FLOW_BUFFER_BYTES) {
                flow.buffer.write(buf, payloadOff, minOf(payloadLen, MAX_FLOW_BUFFER_BYTES - flow.buffer.size()))
            }
            flow.expectedClientSeq = seq + payloadLen
            // ACK what we received so the sender's stack doesn't stall waiting for us.
            try {
                sendTcp(output, srcIp, dstIp, dstPort, srcPort, flow.ourSeq, flow.expectedClientSeq,
                    synFlag = false, ackFlag = true, rstFlag = false, payload = ByteArray(0))
            } catch (t: Throwable) {
                log("ACK send failed for $key: $t")
            }

            val bytes = flow.buffer.toByteArray()
            var sni: String? = null
            try {
                sni = TlsSniParser.extractSni(bytes)
            } catch (t: Throwable) {
                log("SNI parse error for $key (destination already logged): $t")
            }
            // A "tweak" (an HTTP CONNECT request, custom headers, an injection payload with
            // [host]/[crlf]/[split] placeholders) is the opposite of TLS: it's plaintext sent
            // before any encryption, so it's already fully readable the moment it arrives. If
            // the first byte isn't 0x16 (TLS Handshake), this almost certainly IS the payload -
            // report it right away rather than waiting for more data that may never come.
            val isTls = bytes.isNotEmpty() && (bytes[0].toInt() and 0xFF) == 0x16
            val preview = if (!isTls && bytes.isNotEmpty()) printablePreview(bytes) else null
            if (sni != null || preview != null || flow.buffer.size() >= MAX_FLOW_BUFFER_BYTES) {
                addEvent(CapturedEvent("TCP", flow.destIp, flow.destPort, sni = sni, payloadPreview = preview,
                    note = if (sni == null && preview == null) "no SNI or readable payload found in first ${flow.buffer.size()} bytes" else null))
                try {
                    sendTcp(output, srcIp, dstIp, dstPort, srcPort, flow.ourSeq, flow.expectedClientSeq,
                        synFlag = false, ackFlag = true, rstFlag = true, payload = ByteArray(0))
                } catch (_: Throwable) {}
                flow.done = true
                flows.remove(key)
            }
        }
    }

    /** Builds and writes one IPv4+TCP packet back into the tunnel, addressed as if it came
     *  from (fromIp, fromPort) to (toIp, toPort) - i.e. swapped relative to the packet we're
     *  replying to, since we're impersonating the destination the app is trying to reach. */
    private fun sendTcp(
        output: FileOutputStream,
        toIp: String, fromIp: String, fromPort: Int, toPort: Int,
        seq: Long, ackNum: Long,
        synFlag: Boolean, ackFlag: Boolean, rstFlag: Boolean,
        payload: ByteArray
    ) {
        val tcpHeaderLen = 20
        val tcpTotal = tcpHeaderLen + payload.size
        val tcp = ByteArray(tcpTotal)
        writeU16(tcp, 0, fromPort)
        writeU16(tcp, 2, toPort)
        writeU32(tcp, 4, seq)
        writeU32(tcp, 8, ackNum)
        tcp[12] = ((tcpHeaderLen / 4) shl 4).toByte()
        var flags = 0
        if (synFlag) flags = flags or 0x02
        if (ackFlag) flags = flags or 0x10
        if (rstFlag) flags = flags or 0x04
        tcp[13] = flags.toByte()
        writeU16(tcp, 14, 65535) // window
        writeU16(tcp, 16, 0)     // checksum placeholder
        writeU16(tcp, 18, 0)     // urgent pointer
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, tcp, tcpHeaderLen, payload.size)

        val pseudo = ByteArray(12 + tcpTotal)
        writeIp(pseudo, 0, fromIp)
        writeIp(pseudo, 4, toIp)
        pseudo[8] = 0
        pseudo[9] = 6 // TCP
        writeU16(pseudo, 10, tcpTotal)
        System.arraycopy(tcp, 0, pseudo, 12, tcpTotal)
        val tcpChecksum = Checksum.compute(pseudo)
        writeU16(tcp, 16, tcpChecksum)

        val ipHeaderLen = 20
        val totalLen = ipHeaderLen + tcpTotal
        val packet = ByteArray(totalLen)
        packet[0] = (0x45).toByte() // version 4, IHL 5
        packet[1] = 0
        writeU16(packet, 2, totalLen)
        writeU16(packet, 4, 0) // identification
        writeU16(packet, 6, 0) // flags/fragment offset
        packet[8] = 64 // TTL
        packet[9] = 6  // protocol = TCP
        writeU16(packet, 10, 0) // checksum placeholder
        writeIp(packet, 12, fromIp)
        writeIp(packet, 16, toIp)
        val ipChecksum = Checksum.compute(packet, ipHeaderLen)
        writeU16(packet, 10, ipChecksum)
        System.arraycopy(tcp, 0, packet, ipHeaderLen, tcpTotal)

        output.write(packet)
    }

    private fun writeU16(buf: ByteArray, off: Int, value: Int) {
        buf[off] = ((value shr 8) and 0xFF).toByte()
        buf[off + 1] = (value and 0xFF).toByte()
    }

    private fun writeU32(buf: ByteArray, off: Int, value: Long) {
        buf[off] = ((value shr 24) and 0xFF).toByte()
        buf[off + 1] = ((value shr 16) and 0xFF).toByte()
        buf[off + 2] = ((value shr 8) and 0xFF).toByte()
        buf[off + 3] = (value and 0xFF).toByte()
    }

    private fun writeIp(buf: ByteArray, off: Int, ip: String) {
        val parts = ip.split(".")
        for (i in 0 until 4) buf[off + i] = (parts[i].toInt() and 0xFF).toByte()
    }
}
