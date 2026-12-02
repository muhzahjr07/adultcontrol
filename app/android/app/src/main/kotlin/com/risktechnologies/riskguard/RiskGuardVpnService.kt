package com.risktechnologies.riskguard

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local on-device Android VpnService intercepting DNS queries (UDP/53) to block
 * adult content domains, custom blocklist sites, and DoH bypasses without routing
 * traffic through any external third-party server.
 */
class RiskGuardVpnService : VpnService() {
    private var vpnInterface: ParcelFileDescriptor? = null
    private var workerThread: Thread? = null
    private val running = AtomicBoolean(false)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }
        startVpn()
        return START_STICKY
    }

    private fun startVpn() {
        if (running.getAndSet(true)) return
        val builder = Builder()
            .setSession("RiskGuard Shield (Risk Technologies)")
            .addAddress("10.214.0.1", 32)
            .addDnsServer("10.214.0.2")
            .addRoute("10.214.0.2", 32)

        vpnInterface = builder.establish() ?: run {
            running.set(false)
            return
        }
        isVpnRunning = true

        val pfd = vpnInterface ?: return
        val policyCache = PolicyCache(applicationContext)

        workerThread = Thread {
            val input = FileInputStream(pfd.fileDescriptor)
            val output = FileOutputStream(pfd.fileDescriptor)
            val packetBuf = ByteArray(32767)

            while (running.get()) {
                try {
                    val length = input.read(packetBuf)
                    if (length <= 28) continue

                    // Check IPv4 UDP packet destined to port 53
                    val version = (packetBuf[0].toInt() shr 4) and 0xF
                    val ihl = (packetBuf[0].toInt() and 0xF) * 4
                    val protocol = packetBuf[9].toInt() and 0xFF
                    if (version != 4 || protocol != 17 || length < ihl + 8) continue

                    val dstPort = ((packetBuf[ihl + 2].toInt() and 0xFF) shl 8) or
                        (packetBuf[ihl + 3].toInt() and 0xFF)
                    if (dstPort != 53) continue

                    val dnsOffset = ihl + 8
                    val dnsLen = length - dnsOffset
                    val dnsPayload = packetBuf.copyOfRange(dnsOffset, length)
                    val qname = extractDnsQname(dnsPayload)

                    val dnsResponse = if (qname != null && policyCache.isDomainBlocked(qname)) {
                        buildBlockedDnsPayload(dnsPayload)
                    } else {
                        forwardDnsUpstream(dnsPayload, dnsLen)
                    }

                    if (dnsResponse != null) {
                        val ipResp = wrapIpv4UdpResponse(packetBuf, ihl, dnsResponse)
                        output.write(ipResp)
                    }
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }.apply {
            name = "RiskGuardVpnDnsWorker"
            start()
        }
    }

    private fun forwardDnsUpstream(payload: ByteArray, length: Int): ByteArray? {
        return try {
            val socket = DatagramSocket()
            protect(socket)
            socket.soTimeout = 2500
            val upstream = InetAddress.getByName("1.1.1.1")
            socket.send(DatagramPacket(payload, length, upstream, 53))
            val respBuf = ByteArray(2048)
            val respPkt = DatagramPacket(respBuf, respBuf.size)
            socket.receive(respPkt)
            socket.close()
            respBuf.copyOf(respPkt.length)
        } catch (_: Exception) {
            null
        }
    }

    private fun extractDnsQname(dns: ByteArray): String? {
        if (dns.size < 13) return null
        val labels = mutableListOf<String>()
        var pos = 12
        while (pos < dns.size) {
            val len = dns[pos].toInt() and 0xFF
            pos++
            if (len == 0) break
            if (len > 63 || pos + len > dns.size) return null
            labels.add(String(dns, pos, len))
            pos += len
        }
        return if (labels.isEmpty()) null else labels.joinToString(".").lowercase()
    }

    private fun buildBlockedDnsPayload(query: ByteArray): ByteArray {
        val resp = query.copyOf()
        if (resp.size >= 4) {
            resp[2] = 0x81.toByte()
            resp[3] = 0x83.toByte() // NXDOMAIN
        }
        return resp
    }

    private fun wrapIpv4UdpResponse(orig: ByteArray, ihl: Int, dnsResp: ByteArray): ByteArray {
        val udpLen = 8 + dnsResp.size
        val totalLen = 20 + udpLen
        val out = ByteArray(totalLen)
        out[0] = 0x45
        out[2] = (totalLen shr 8).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[8] = 64 // TTL
        out[9] = 17 // UDP
        // Swap src/dst IP
        System.arraycopy(orig, 16, out, 12, 4)
        System.arraycopy(orig, 12, out, 16, 4)
        // IPv4 header checksum
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((out[i].toInt() and 0xFF) shl 8) or (out[i + 1].toInt() and 0xFF)
        }
        while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        val csum = sum.inv() and 0xFFFF
        out[10] = (csum shr 8).toByte()
        out[11] = (csum and 0xFF).toByte()
        // Swap src/dst UDP ports
        out[20] = orig[ihl + 2]
        out[21] = orig[ihl + 3]
        out[22] = orig[ihl]
        out[23] = orig[ihl + 1]
        out[24] = (udpLen shr 8).toByte()
        out[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsResp, 0, out, 28, dnsResp.size)
        return out
    }

    private fun stopVpn() {
        running.set(false)
        isVpnRunning = false
        try {
            vpnInterface?.close()
        } catch (_: Exception) {}
        vpnInterface = null
        workerThread?.interrupt()
        stopSelf()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.risktechnologies.riskguard.VPN_START"
        const val ACTION_STOP = "com.risktechnologies.riskguard.VPN_STOP"
        @Volatile
        var isVpnRunning: Boolean = false
    }
}
