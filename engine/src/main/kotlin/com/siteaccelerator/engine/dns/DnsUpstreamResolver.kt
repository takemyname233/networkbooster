package com.siteaccelerator.engine.dns

import com.siteaccelerator.engine.net.SocketConfigurator
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * 直连原网络 DNS 服务器的解析器，支持 UDP 53 与 TC 后的 TCP 53 回退。
 * 所有 socket 通过 SocketConfigurator 绑定到底层网络并绕开本应用的 VPN。
 */
class DnsUpstreamResolver(
    private val configurator: SocketConfigurator? = null,
) {
    fun resolve(
        servers: List<InetAddress>,
        queryWire: ByteArray,
        timeoutMs: Long = 1500,
    ): ByteArray? {
        if (servers.isEmpty() || queryWire.size < 12) return null
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        for (server in servers.take(2)) {
            val remaining = remainingMs(deadline)
            if (remaining <= 0) break
            val udp = exchangeUdp(server, queryWire, remaining) ?: continue
            if (isTruncated(udp)) {
                val tcpRemaining = remainingMs(deadline)
                if (tcpRemaining > 0) {
                    val tcp = exchangeTcp(server, queryWire, tcpRemaining)
                    if (tcp != null) return tcp
                }
            }
            return udp
        }
        return null
    }

    fun exchangeUdp(server: InetAddress, queryWire: ByteArray, timeoutMs: Long): ByteArray? {
        if (queryWire.size < 2) return null
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            configurator?.configure(socket)
            socket.connect(server, 53)
            socket.send(DatagramPacket(queryWire, queryWire.size))
            val buffer = ByteArray(4096)
            val deadline = System.nanoTime() + timeoutMs * 1_000_000L
            var result: ByteArray? = null
            while (result == null) {
                val remaining = remainingMs(deadline)
                if (remaining <= 0) break
                socket.soTimeout = remaining.coerceAtLeast(1).toInt()
                val packet = DatagramPacket(buffer, buffer.size)
                socket.receive(packet)
                if (packet.length >= 12 && buffer[0] == queryWire[0] && buffer[1] == queryWire[1]) {
                    result = buffer.copyOf(packet.length)
                }
            }
            result
        } catch (_: Exception) {
            null
        } finally {
            runCatching { socket?.close() }
        }
    }

    fun exchangeTcp(server: InetAddress, queryWire: ByteArray, timeoutMs: Long): ByteArray? {
        var socket: Socket? = null
        return try {
            socket = Socket()
            configurator?.configure(socket)
            socket.tcpNoDelay = true
            val timeoutInt = timeoutMs.coerceIn(50, Int.MAX_VALUE.toLong()).toInt()
            socket.connect(InetSocketAddress(server, 53), timeoutInt)
            socket.soTimeout = timeoutInt
            val output = socket.getOutputStream()
            val length = queryWire.size
            output.write(byteArrayOf((length shr 8).toByte(), (length and 0xFF).toByte()))
            output.write(queryWire)
            output.flush()
            val input = DataInputStream(socket.getInputStream())
            val responseLength = input.readUnsignedShort()
            if (responseLength <= 0 || responseLength > 65535) return null
            val buffer = ByteArray(responseLength)
            input.readFully(buffer)
            buffer
        } catch (_: Exception) {
            null
        } finally {
            runCatching { socket?.close() }
        }
    }

    private fun isTruncated(wire: ByteArray): Boolean = wire.size >= 4 && (wire[2].toInt() and 0x02) != 0

    private fun remainingMs(deadlineNanos: Long): Long =
        ((deadlineNanos - System.nanoTime()) / 1_000_000L)
}
