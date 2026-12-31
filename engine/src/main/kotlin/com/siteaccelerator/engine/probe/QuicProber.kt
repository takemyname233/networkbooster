package com.siteaccelerator.engine.probe

import com.siteaccelerator.engine.model.QuicProbeResult
import com.siteaccelerator.engine.net.SocketConfigurator
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Random

/**
 * UDP 443 轻量可达性探测：发送一个使用保留版本号的 QUIC 长头包（填充到 1200 字节），
 * 服务器若可达会回复 Version Negotiation（或 Initial/Retry）明文报文。
 * 不建立 QUIC 连接、不解密、不下载应用数据，只用于判断该候选 IP 的 UDP 443 是否可达及往返时延。
 */
class QuicProber(
    private val configurator: SocketConfigurator? = null,
    private val random: Random = Random(),
) {
    fun probe(ip: String, timeoutMs: Long = 700L, port: Int = 443): QuicProbeResult {
        var socket: DatagramSocket? = null
        val address = try {
            InetAddress.getByName(ip)
        } catch (e: Exception) {
            return QuicProbeResult(false, error = "地址无效")
        }
        return try {
            socket = DatagramSocket()
            configurator?.configure(socket)
            socket.soTimeout = timeoutMs.coerceIn(50, Int.MAX_VALUE.toLong()).toInt()
            socket.connect(address, port)
            val probePacket = buildVersionNegotiationProbe()
            val start = System.nanoTime()
            socket.send(DatagramPacket(probePacket, probePacket.size))
            val buffer = ByteArray(1500)
            val response = DatagramPacket(buffer, buffer.size)
            socket.receive(response)
            val rttMs = (System.nanoTime() - start) / 1_000_000.0
            if (response.length >= 7 && (buffer[0].toInt() and 0x80) != 0) {
                QuicProbeResult(true, rttMs = rttMs)
            } else {
                QuicProbeResult(false, error = "响应不是 QUIC 长头报文")
            }
        } catch (e: Exception) {
            QuicProbeResult(false, error = if (e is java.net.SocketTimeoutException) "超时" else e.javaClass.simpleName)
        } finally {
            runCatching { socket?.close() }
        }
    }

    companion object {
        private const val LONG_HEADER_FLAG = 0xC0
        private const val RESERVED_VERSION = 0x1A2A3A4A
        private const val MIN_INITIAL_SIZE = 1200

        fun buildVersionNegotiationProbe(random: Random = Random()): ByteArray {
            val dcidLen = 8
            val scidLen = 8
            val packet = ByteArray(MIN_INITIAL_SIZE)
            var offset = 0
            packet[offset++] = LONG_HEADER_FLAG.toByte()
            packet[offset++] = ((RESERVED_VERSION shr 24) and 0xFF).toByte()
            packet[offset++] = ((RESERVED_VERSION shr 16) and 0xFF).toByte()
            packet[offset++] = ((RESERVED_VERSION shr 8) and 0xFF).toByte()
            packet[offset++] = (RESERVED_VERSION and 0xFF).toByte()
            packet[offset++] = dcidLen.toByte()
            for (i in 0 until dcidLen) packet[offset++] = random.nextInt(256).toByte()
            packet[offset++] = scidLen.toByte()
            for (i in 0 until scidLen) packet[offset++] = random.nextInt(256).toByte()
            return packet
        }
    }
}
