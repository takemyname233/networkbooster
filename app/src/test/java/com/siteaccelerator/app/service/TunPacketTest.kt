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
}
