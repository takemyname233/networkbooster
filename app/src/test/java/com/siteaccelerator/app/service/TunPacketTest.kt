package com.siteaccelerator.app.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class TunPacketTest {

    private fun put16(buffer: ByteArray, offset: Int, value: Int) {
        buffer[offset] = ((value shr 8) and 0xFF).toByte()
        buffer[offset + 1] = (value and 0xFF).toByte()
    }

    private fun ipv4QueryPacket(clientIp: ByteArray, payload: ByteArray): ByteArray {
        val udpLength = 8 + payload.size
        val totalLength = 20 + udpLength
        val packet = ByteArray(totalLength)
        packet[0] = 0x45
        put16(packet, 2, totalLength)
        packet[8] = 64
        packet[9] = 17
        clientIp.copyInto(packet, 12)
        TunPacket.fakeDnsV4Bytes.copyInto(packet, 16)
        put16(packet, 20, 53000)
        put16(packet, 22, 53)
        put16(packet, 24, udpLength)
        payload.copyInto(packet, 28)
        return packet
    }

    private fun ipv6QueryPacket(clientIp: ByteArray, payload: ByteArray): ByteArray {
        val udpLength = 8 + payload.size
        val packet = ByteArray(40 + udpLength)
        packet[0] = 0x60
        put16(packet, 4, udpLength)
        packet[6] = 17
        packet[7] = 64
        clientIp.copyInto(packet, 8)
        TunPacket.fakeDnsV6Bytes.copyInto(packet, 24)
        put16(packet, 40, 53001)
        put16(packet, 42, 53)
        put16(packet, 44, udpLength)
        payload.copyInto(packet, 48)
        return packet
    }

    private fun sum16(data: ByteArray): Int {
        var sum = 0
        var i = 0
        while (i + 1 < data.size) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < data.size) sum += (data[i].toInt() and 0xFF) shl 8
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum
    }

    private fun verifyIpv4UdpChecksum(packet: ByteArray, udpOffset: Int) {
        val ipHeader = packet.copyOfRange(0, 20)
        assertEquals(0xFFFF, sum16(ipHeader))
        val udpLength = ((packet[udpOffset + 4].toInt() and 0xFF) shl 8) or (packet[udpOffset + 5].toInt() and 0xFF)
        val pseudo = ByteArray(12 + udpLength)
        packet.copyInto(pseudo, 0, 12, 16)
        packet.copyInto(pseudo, 4, 16, 20)
        pseudo[8] = 0
        pseudo[9] = 17
        put16(pseudo, 10, udpLength)
        packet.copyInto(pseudo, 12, udpOffset, udpOffset + udpLength)
        assertEquals(0xFFFF, sum16(pseudo))
    }

    private fun verifyIpv6UdpChecksum(packet: ByteArray) {
        val udpLength = ((packet[44].toInt() and 0xFF) shl 8) or (packet[45].toInt() and 0xFF)
        val pseudo = ByteArray(40 + udpLength)
        packet.copyInto(pseudo, 0, 8, 24)
        packet.copyInto(pseudo, 16, 24, 40)
        put16(pseudo, 36, udpLength)
        pseudo[39] = 17
        packet.copyInto(pseudo, 40, 40, 40 + udpLength)
        assertEquals(0xFFFF, sum16(pseudo))
    }

    @Test
    fun ipv4RoundTripProducesValidChecksums() {
        val payload = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
        val requestPacket = ipv4QueryPacket(byteArrayOf(192.toByte(), 168.toByte(), 1, 50), payload)
        val request = TunPacket.parseDnsUdp(requestPacket, requestPacket.size)
        assertNotNull(request)
        assertEquals(4, request!!.version)
        assertEquals(53000, request.sourcePort)
        assertEquals(53, request.destinationPort)
        assertTrue(request.payload.contentEquals(payload))

        val responsePayload = ByteArray(33) { it.toByte() }
        val responsePacket = TunPacket.buildUdpResponse(request, responsePayload, 77)
        assertEquals(4, (responsePacket[0].toInt() ushr 4) and 0x0F)
        assertEquals(17, responsePacket[9].toInt() and 0xFF)
        assertEquals(53, ((responsePacket[20].toInt() and 0xFF) shl 8) or (responsePacket[21].toInt() and 0xFF))
        assertEquals(53000, ((responsePacket[22].toInt() and 0xFF) shl 8) or (responsePacket[23].toInt() and 0xFF))
        assertTrue(responsePacket.copyOfRange(28, 28 + responsePayload.size).contentEquals(responsePayload))
        verifyIpv4UdpChecksum(responsePacket, 20)

        // 目的端口不是 53 时应忽略
        val nonDns = requestPacket.copyOf().also { put16(it, 22, 54) }
        assertNull(TunPacket.parseDnsUdp(nonDns, nonDns.size))
    }

    @Test
    fun ipv6RoundTripProducesValidChecksum() {
        val payload = byteArrayOf(0x12, 0x34, 0x01, 0x00)
        val clientIp = InetAddress.getByName("2001:db8::1234").address
        val requestPacket = ipv6QueryPacket(clientIp, payload)
        val request = TunPacket.parseDnsUdp(requestPacket, requestPacket.size)
        assertNotNull(request)
        assertEquals(6, request!!.version)
        assertEquals(53001, request.sourcePort)
        assertTrue(request.payload.contentEquals(payload))

        val responsePayload = ByteArray(41) { (it * 3).toByte() }
        val responsePacket = TunPacket.buildUdpResponse(request, responsePayload, 1)
        assertEquals(6, (responsePacket[0].toInt() ushr 4) and 0x0F)
        assertEquals(17, responsePacket[6].toInt() and 0xFF)
        assertTrue(responsePacket.copyOfRange(48, 48 + responsePayload.size).contentEquals(responsePayload))
        verifyIpv6UdpChecksum(responsePacket)
    }

    private fun put32(buffer: ByteArray, offset: Int, value: Long) {
        buffer[offset] = ((value shr 24) and 0xFF).toByte()
        buffer[offset + 1] = ((value shr 16) and 0xFF).toByte()
        buffer[offset + 2] = ((value shr 8) and 0xFF).toByte()
        buffer[offset + 3] = (value and 0xFF).toByte()
    }

    private fun read32(buffer: ByteArray, offset: Int): Long {
        return ((buffer[offset].toLong() and 0xFF) shl 24) or
            ((buffer[offset + 1].toLong() and 0xFF) shl 16) or
            ((buffer[offset + 2].toLong() and 0xFF) shl 8) or
            (buffer[offset + 3].toLong() and 0xFF)
    }

    private fun ipv4TcpPacket(
        clientIp: ByteArray,
        payload: ByteArray,
        seq: Long,
        ack: Long,
        flags: Int,
    ): ByteArray {
        val tcpLength = 20 + payload.size
        val total = 20 + tcpLength
        val packet = ByteArray(total)
        packet[0] = 0x45
        put16(packet, 2, total)
        packet[8] = 64
        packet[9] = 6
        clientIp.copyInto(packet, 12)
        TunPacket.fakeDnsV4Bytes.copyInto(packet, 16)
        put16(packet, 20, 53000)
        put16(packet, 22, 53)
        put32(packet, 24, seq)
        put32(packet, 28, ack)
        packet[32] = 0x50
        packet[33] = flags.toByte()
        put16(packet, 34, 64240)
        if (payload.isNotEmpty()) payload.copyInto(packet, 40)
        return packet
    }

    private fun ipv6TcpPacket(
        clientIp: ByteArray,
        payload: ByteArray,
        seq: Long,
        ack: Long,
        flags: Int,
    ): ByteArray {
        val tcpLength = 20 + payload.size
        val packet = ByteArray(40 + tcpLength)
        packet[0] = 0x60
        put16(packet, 4, tcpLength)
        packet[6] = 6
        packet[7] = 64
        clientIp.copyInto(packet, 8)
        TunPacket.fakeDnsV6Bytes.copyInto(packet, 24)
        put16(packet, 40, 53001)
        put16(packet, 42, 53)
        put32(packet, 44, seq)
        put32(packet, 48, ack)
        packet[52] = 0x50
        packet[53] = flags.toByte()
        put16(packet, 54, 64240)
        if (payload.isNotEmpty()) payload.copyInto(packet, 60)
        return packet
    }

    @Test
    fun ipv4TcpParsesAndBuildsValidChecksums() {
        val client = byteArrayOf(192.toByte(), 168.toByte(), 1, 50)
        val payload = byteArrayOf(0, 4, 1, 2, 3, 4)
        val requestPacket = ipv4TcpPacket(client, payload, seq = 1000, ack = 0, flags = TunPacket.TCP_SYN or TunPacket.TCP_ACK)
        val request = TunPacket.parseDnsTcp(requestPacket, requestPacket.size)
        assertNotNull(request)
        assertEquals(4, request!!.version)
        assertEquals(53000, request.sourcePort)
        assertEquals(53, request.destinationPort)
        assertEquals(1000L, request.seq)
        assertEquals(0L, request.ack)
        assertEquals(TunPacket.TCP_SYN or TunPacket.TCP_ACK, request.flags)
        assertTrue(request.payload.contentEquals(payload))

        val responsePayload = ByteArray(33) { (it + 1).toByte() }
        val responsePacket = TunPacket.buildTcpResponse(
            version = 4,
            destinationAddress = client,
            destinationPort = 53000,
            seq = 2000,
            ack = 1007,
            flags = TunPacket.TCP_ACK or TunPacket.TCP_PSH,
            payload = responsePayload,
            ipv4Id = 9,
        )
        assertEquals(4, (responsePacket[0].toInt() ushr 4) and 0x0F)
        assertEquals(6, responsePacket[9].toInt() and 0xFF)
        assertEquals(53, ((responsePacket[20].toInt() and 0xFF) shl 8) or (responsePacket[21].toInt() and 0xFF))
        assertEquals(53000, ((responsePacket[22].toInt() and 0xFF) shl 8) or (responsePacket[23].toInt() and 0xFF))
        assertEquals(2000L, read32(responsePacket, 24))
        assertEquals(1007L, read32(responsePacket, 28))
        assertEquals(TunPacket.TCP_ACK or TunPacket.TCP_PSH, responsePacket[33].toInt() and 0x3F)
        assertTrue(responsePacket.copyOfRange(40, 40 + responsePayload.size).contentEquals(responsePayload))

        assertEquals(0xFFFF, sum16(responsePacket.copyOfRange(0, 20)))
        val tcpLength = 20 + responsePayload.size
        val pseudo = ByteArray(12 + tcpLength)
        responsePacket.copyInto(pseudo, 0, 12, 16)
        responsePacket.copyInto(pseudo, 4, 16, 20)
        pseudo[9] = 6
        put16(pseudo, 10, tcpLength)
        responsePacket.copyInto(pseudo, 12, 20, 20 + tcpLength)
        assertEquals(0xFFFF, sum16(pseudo))

        // 目的端口不是 53 或不是 TCP 的报文应被忽略
        val nonDns = requestPacket.copyOf().also { put16(it, 22, 54) }
        assertNull(TunPacket.parseDnsTcp(nonDns, nonDns.size))
        assertNull(TunPacket.parseDnsTcp(requestPacket.copyOf().also { it[9] = 17 }, requestPacket.size))
    }

    @Test
    fun ipv6TcpParsesAndBuildsValidChecksum() {
        val client = InetAddress.getByName("2001:db8::1234").address
        val payload = byteArrayOf(0, 2, 0xAA.toByte(), 0xBB.toByte())
        val requestPacket = ipv6TcpPacket(client, payload, seq = 5, ack = 9, flags = TunPacket.TCP_ACK or TunPacket.TCP_PSH)
        val request = TunPacket.parseDnsTcp(requestPacket, requestPacket.size)
        assertNotNull(request)
        assertEquals(6, request!!.version)
        assertEquals(53001, request.sourcePort)
        assertEquals(5L, request.seq)
        assertEquals(9L, request.ack)
        assertTrue(request.payload.contentEquals(payload))

        val responsePayload = ByteArray(11) { it.toByte() }
        val responsePacket = TunPacket.buildTcpResponse(
            version = 6,
            destinationAddress = client,
            destinationPort = 53001,
            seq = 77,
            ack = 11,
            flags = TunPacket.TCP_SYN or TunPacket.TCP_ACK,
            payload = responsePayload,
        )
        assertEquals(6, (responsePacket[0].toInt() ushr 4) and 0x0F)
        assertEquals(6, responsePacket[6].toInt() and 0xFF)
        assertEquals(77L, read32(responsePacket, 44))
        assertEquals(11L, read32(responsePacket, 48))
        assertTrue(responsePacket.copyOfRange(60, 60 + responsePayload.size).contentEquals(responsePayload))

        val tcpLength = 20 + responsePayload.size
        val pseudo = ByteArray(40 + tcpLength)
        responsePacket.copyInto(pseudo, 0, 8, 24)
        responsePacket.copyInto(pseudo, 16, 24, 40)
        pseudo[36] = ((tcpLength shr 24) and 0xFF).toByte()
        pseudo[37] = ((tcpLength shr 16) and 0xFF).toByte()
        pseudo[38] = ((tcpLength shr 8) and 0xFF).toByte()
        pseudo[39] = 6
        responsePacket.copyInto(pseudo, 40, 40, 40 + tcpLength)
        assertEquals(0xFFFF, sum16(pseudo))
    }
}
