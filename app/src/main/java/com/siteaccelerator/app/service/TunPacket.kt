package com.siteaccelerator.app.service

import java.net.InetAddress

/**
 * TUN 内 IPv4/IPv6 UDP 53 与 TCP 53 报文的最小解析与应答构造。
 * 仅处理发往虚拟 DNS 地址的 DNS 报文；正文流量不进入 TUN。
 */
object TunPacket {
    const val FAKE_TUN_V4 = "10.111.222.1"
    const val FAKE_DNS_V4 = "10.111.222.2"
    const val FAKE_TUN_V6 = "fd00:111:222::1"
    const val FAKE_DNS_V6 = "fd00:111:222::2"

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    val fakeDnsV4Bytes: ByteArray = InetAddress.getByName(FAKE_DNS_V4).address
    val fakeDnsV6Bytes: ByteArray = InetAddress.getByName(FAKE_DNS_V6).address

    data class UdpDnsPacket(
        val version: Int,
        val sourceAddress: ByteArray,
        val destinationAddress: ByteArray,
        val sourcePort: Int,
        val destinationPort: Int,
        val payload: ByteArray,
    )

    data class TcpDnsPacket(
        val version: Int,
        val sourceAddress: ByteArray,
        val destinationAddress: ByteArray,
        val sourcePort: Int,
        val destinationPort: Int,
        val seq: Long,
        val ack: Long,
        val flags: Int,
        val window: Int,
        val payload: ByteArray,
    )

    fun parseDnsUdp(packet: ByteArray, length: Int): UdpDnsPacket? {
        if (length < 28 || packet.size < length) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4Udp(packet, length)
            6 -> parseIpv6Udp(packet, length)
            else -> null
        }
    }

    private fun parseIpv4Udp(packet: ByteArray, length: Int): UdpDnsPacket? {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        if ((packet[9].toInt() and 0xFF) != 17) return null
        val totalLength = u16(packet, 2)
        val boundedLength = minOf(length, totalLength)
        if (boundedLength < ihl + 8) return null
        val source = packet.copyOfRange(12, 16)
        val destination = packet.copyOfRange(16, 20)
        val sourcePort = u16(packet, ihl)
        val destinationPort = u16(packet, ihl + 2)
        if (destinationPort != 53) return null
        val udpLength = u16(packet, ihl + 4)
        if (udpLength < 8) return null
        val payloadEnd = minOf(boundedLength, ihl + udpLength)
        if (payloadEnd <= ihl + 8) return null
        return UdpDnsPacket(
            version = 4,
            sourceAddress = source,
            destinationAddress = destination,
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            payload = packet.copyOfRange(ihl + 8, payloadEnd),
        )
    }

    private fun parseIpv6Udp(packet: ByteArray, length: Int): UdpDnsPacket? {
        if (length < 48) return null
        if ((packet[6].toInt() and 0xFF) != 17) return null
        val payloadLength = u16(packet, 4)
        val boundedLength = minOf(length, 40 + payloadLength)
        if (boundedLength < 48) return null
        val source = packet.copyOfRange(8, 24)
        val destination = packet.copyOfRange(24, 40)
        val sourcePort = u16(packet, 40)
        val destinationPort = u16(packet, 42)
        if (destinationPort != 53) return null
        val udpLength = u16(packet, 44)
        if (udpLength < 8) return null
        val payloadEnd = minOf(boundedLength, 48 + udpLength - 8)
        if (payloadEnd <= 48) return null
        return UdpDnsPacket(
            version = 6,
            sourceAddress = source,
            destinationAddress = destination,
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            payload = packet.copyOfRange(48, payloadEnd),
        )
    }

    /**
     * 解析发往 53 端口的 TCP 报文（系统 DNS 在应答截断或大报文时会回退到 TCP 53）。
     * 不处理分片与扩展头；TUN 内由系统直接发出、MTU 4096，实际不会出现分片。
     */
    fun parseDnsTcp(packet: ByteArray, length: Int): TcpDnsPacket? {
        if (length < 40 || packet.size < length) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4Tcp(packet, length)
            6 -> parseIpv6Tcp(packet, length)
            else -> null
        }
    }

    private fun parseIpv4Tcp(packet: ByteArray, length: Int): TcpDnsPacket? {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 20) return null
        if ((packet[9].toInt() and 0xFF) != 6) return null
        val totalLength = u16(packet, 2)
        val boundedLength = minOf(length, if (totalLength >= ihl + 20) totalLength else length)
        if (boundedLength < ihl + 20) return null
        val sourcePort = u16(packet, ihl)
        val destinationPort = u16(packet, ihl + 2)
        if (destinationPort != 53) return null
        val dataOffset = ((packet[ihl + 12].toInt() and 0xF0) ushr 4) * 4
        if (dataOffset < 20 || ihl + dataOffset > boundedLength) return null
        val payloadStart = ihl + dataOffset
        return TcpDnsPacket(
            version = 4,
            sourceAddress = packet.copyOfRange(12, 16),
            destinationAddress = packet.copyOfRange(16, 20),
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            seq = u32(packet, ihl + 4),
            ack = u32(packet, ihl + 8),
            flags = packet[ihl + 13].toInt() and 0x3F,
            window = u16(packet, ihl + 14),
            payload = if (boundedLength > payloadStart) packet.copyOfRange(payloadStart, boundedLength) else ByteArray(0),
        )
    }

    private fun parseIpv6Tcp(packet: ByteArray, length: Int): TcpDnsPacket? {
        if (length < 60) return null
        if ((packet[6].toInt() and 0xFF) != 6) return null
        val payloadLength = u16(packet, 4)
        val boundedLength = minOf(length, 40 + payloadLength)
        if (boundedLength < 60) return null
        val sourcePort = u16(packet, 40)
        val destinationPort = u16(packet, 42)
        if (destinationPort != 53) return null
        val dataOffset = ((packet[52].toInt() and 0xF0) ushr 4) * 4
        if (dataOffset < 20 || 40 + dataOffset > boundedLength) return null
        val payloadStart = 40 + dataOffset
        return TcpDnsPacket(
            version = 6,
            sourceAddress = packet.copyOfRange(8, 24),
            destinationAddress = packet.copyOfRange(24, 40),
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            seq = u32(packet, 44),
            ack = u32(packet, 48),
            flags = packet[53].toInt() and 0x3F,
            window = u16(packet, 54),
            payload = if (boundedLength > payloadStart) packet.copyOfRange(payloadStart, boundedLength) else ByteArray(0),
        )
    }

    /**
     * 构造以虚拟 DNS 地址为源、发往客户端的 TCP 报文（SYN-ACK / ACK / PSH-ACK / FIN-ACK）。
     */
    fun buildTcpResponse(
        version: Int,
        destinationAddress: ByteArray,
        destinationPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray = ByteArray(0),
        ipv4Id: Int = 0,
        window: Int = 64240,
    ): ByteArray {
        return if (version == 4) {
            buildIpv4Tcp(
                sourceAddress = fakeDnsV4Bytes,
                destinationAddress = destinationAddress,
                sourcePort = 53,
                destinationPort = destinationPort,
                seq = seq,
                ack = ack,
                flags = flags,
                window = window,
                payload = payload,
                ipv4Id = ipv4Id,
            )
        } else {
            buildIpv6Tcp(
                sourceAddress = fakeDnsV6Bytes,
                destinationAddress = destinationAddress,
                sourcePort = 53,
                destinationPort = destinationPort,
                seq = seq,
                ack = ack,
                flags = flags,
                window = window,
                payload = payload,
            )
        }
    }

    private fun buildIpv4Tcp(
        sourceAddress: ByteArray,
        destinationAddress: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int,
        payload: ByteArray,
        ipv4Id: Int,
    ): ByteArray {
        val tcpLength = 20 + payload.size
        val totalLength = 20 + tcpLength
        val out = ByteArray(totalLength)
        out[0] = 0x45
        putU16(out, 2, totalLength)
        putU16(out, 4, ipv4Id and 0xFFFF)
        putU16(out, 6, 0x4000)
        out[8] = 64
        out[9] = 6
        sourceAddress.copyInto(out, 12, 0, 4)
        destinationAddress.copyInto(out, 16, 0, 4)
        writeTcpHeader(out, 20, sourcePort, destinationPort, seq, ack, flags, window, payload)
        payload.copyInto(out, 40)

        val pseudo = ByteArray(12 + tcpLength)
        sourceAddress.copyInto(pseudo, 0, 0, 4)
        destinationAddress.copyInto(pseudo, 4, 0, 4)
        pseudo[8] = 0
        pseudo[9] = 6
        putU16(pseudo, 10, tcpLength)
        out.copyInto(pseudo, 12, 20, 20 + tcpLength)
        putU16(out, 20 + 16, checksum(pseudo))

        val ipChecksum = checksum(out.copyOfRange(0, 20))
        putU16(out, 10, ipChecksum)
        return out
    }

    private fun buildIpv6Tcp(
        sourceAddress: ByteArray,
        destinationAddress: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int,
        payload: ByteArray,
    ): ByteArray {
        val tcpLength = 20 + payload.size
        val out = ByteArray(40 + tcpLength)
        out[0] = 0x60
        putU16(out, 4, tcpLength)
        out[6] = 6
        out[7] = 64
        sourceAddress.copyInto(out, 8, 0, 16)
        destinationAddress.copyInto(out, 24, 0, 16)
        writeTcpHeader(out, 40, sourcePort, destinationPort, seq, ack, flags, window, payload)
        payload.copyInto(out, 60)

        val pseudo = ByteArray(40 + tcpLength)
        sourceAddress.copyInto(pseudo, 0, 0, 16)
        destinationAddress.copyInto(pseudo, 16, 0, 16)
        putU32(pseudo, 36, tcpLength.toLong())
        pseudo[39] = 6
        out.copyInto(pseudo, 40, 40, 40 + tcpLength)
        putU16(out, 40 + 16, checksum(pseudo))
        return out
    }

    private fun writeTcpHeader(
        out: ByteArray,
        tcpOffset: Int,
        sourcePort: Int,
        destinationPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int,
        payload: ByteArray,
    ) {
        putU16(out, tcpOffset, sourcePort)
        putU16(out, tcpOffset + 2, destinationPort)
        putU32(out, tcpOffset + 4, seq)
        putU32(out, tcpOffset + 8, ack)
        out[tcpOffset + 12] = 0x50
        out[tcpOffset + 13] = (flags and 0x3F).toByte()
        putU16(out, tcpOffset + 14, window)
        putU16(out, tcpOffset + 16, 0)
        putU16(out, tcpOffset + 18, 0)
    }

    fun buildUdpResponse(request: UdpDnsPacket, payload: ByteArray, ipv4Id: Int): ByteArray {
        return if (request.version == 4) {
            buildIpv4Udp(
                sourceAddress = fakeDnsV4Bytes,
                destinationAddress = request.sourceAddress,
                sourcePort = 53,
                destinationPort = request.sourcePort,
                payload = payload,
                ipv4Id = ipv4Id,
            )
        } else {
            buildIpv6Udp(
                sourceAddress = fakeDnsV6Bytes,
                destinationAddress = request.sourceAddress,
                sourcePort = 53,
                destinationPort = request.sourcePort,
                payload = payload,
            )
        }
    }

    private fun buildIpv4Udp(
        sourceAddress: ByteArray,
        destinationAddress: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray,
        ipv4Id: Int,
    ): ByteArray {
        val udpLength = 8 + payload.size
        val totalLength = 20 + udpLength
        val out = ByteArray(totalLength)
        out[0] = 0x45
        putU16(out, 2, totalLength)
        putU16(out, 4, ipv4Id and 0xFFFF)
        putU16(out, 6, 0x4000) // DF
        out[8] = 64
        out[9] = 17
        sourceAddress.copyInto(out, 12, 0, 4)
        destinationAddress.copyInto(out, 16, 0, 4)

        putU16(out, 20, sourcePort)
        putU16(out, 22, destinationPort)
        putU16(out, 24, udpLength)
        putU16(out, 26, 0)
        payload.copyInto(out, 28)

        val pseudo = ByteArray(12 + udpLength)
        sourceAddress.copyInto(pseudo, 0, 0, 4)
        destinationAddress.copyInto(pseudo, 4, 0, 4)
        pseudo[8] = 0
        pseudo[9] = 17
        putU16(pseudo, 10, udpLength)
        out.copyInto(pseudo, 12, 20, 20 + udpLength)
        val udpChecksum = checksum(pseudo)
        putU16(out, 26, if (udpChecksum == 0) 0xFFFF else udpChecksum)

        val ipChecksum = checksum(out.copyOfRange(0, 20))
        putU16(out, 10, ipChecksum)
        return out
    }

    private fun buildIpv6Udp(
        sourceAddress: ByteArray,
        destinationAddress: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray,
    ): ByteArray {
        val udpLength = 8 + payload.size
        val out = ByteArray(40 + udpLength)
        out[0] = 0x60
        putU16(out, 4, udpLength)
        out[6] = 17
        out[7] = 64
        sourceAddress.copyInto(out, 8, 0, 16)
        destinationAddress.copyInto(out, 24, 0, 16)

        putU16(out, 40, sourcePort)
        putU16(out, 42, destinationPort)
        putU16(out, 44, udpLength)
        putU16(out, 46, 0)
        payload.copyInto(out, 48)

        val pseudo = ByteArray(40 + udpLength)
        sourceAddress.copyInto(pseudo, 0, 0, 16)
        destinationAddress.copyInto(pseudo, 16, 0, 16)
        putU16(pseudo, 36, udpLength)
        pseudo[39] = 17
        out.copyInto(pseudo, 40, 40, 40 + udpLength)
        val udpChecksum = checksum(pseudo)
        putU16(out, 46, if (udpChecksum == 0) 0xFFFF else udpChecksum)
        return out
    }

    private fun u16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }

    private fun u32(data: ByteArray, offset: Int): Long {
        return ((data[offset].toLong() and 0xFF) shl 24) or
            ((data[offset + 1].toLong() and 0xFF) shl 16) or
            ((data[offset + 2].toLong() and 0xFF) shl 8) or
            (data[offset + 3].toLong() and 0xFF)
    }

    private fun putU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = ((value shr 8) and 0xFF).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
    }

    private fun putU32(data: ByteArray, offset: Int, value: Long) {
        data[offset] = ((value shr 24) and 0xFF).toByte()
        data[offset + 1] = ((value shr 16) and 0xFF).toByte()
        data[offset + 2] = ((value shr 8) and 0xFF).toByte()
        data[offset + 3] = (value and 0xFF).toByte()
    }

    private fun checksum(data: ByteArray): Int {
        var sum = 0
        var i = 0
        while (i + 1 < data.size) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < data.size) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }
}
