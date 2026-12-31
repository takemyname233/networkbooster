package com.siteaccelerator.app.service

import java.net.InetAddress

/**
 * TUN 内 IPv4/IPv6 UDP DNS 报文的最小解析与应答构造。
 * 仅处理发往虚拟 DNS 地址的 UDP 53 报文；正文流量不进入 TUN。
 */
object TunPacket {
    const val FAKE_TUN_V4 = "10.111.222.1"
    const val FAKE_DNS_V4 = "10.111.222.2"
    const val FAKE_TUN_V6 = "fd00:111:222::1"
    const val FAKE_DNS_V6 = "fd00:111:222::2"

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

    private fun putU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = ((value shr 8) and 0xFF).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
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
