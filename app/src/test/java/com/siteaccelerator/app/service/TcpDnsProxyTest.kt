package com.siteaccelerator.app.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

@OptIn(ExperimentalCoroutinesApi::class)
class TcpDnsProxyTest {

    private data class Outgoing(
        val seq: Long,
        val ack: Long,
        val flags: Int,
        val payload: ByteArray,
    )

    private fun put16(buffer: ByteArray, offset: Int, value: Int) {
        buffer[offset] = ((value shr 8) and 0xFF).toByte()
        buffer[offset + 1] = (value and 0xFF).toByte()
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

    private fun clientPacket(
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray,
    ): TunPacket.TcpDnsPacket {
        val client = byteArrayOf(192.toByte(), 168.toByte(), 1, 50)
        val packet = ByteArray(40 + payload.size)
        packet[0] = 0x45
        put16(packet, 2, packet.size)
        packet[8] = 64
        packet[9] = 6
        client.copyInto(packet, 12)
        TunPacket.fakeDnsV4Bytes.copyInto(packet, 16)
        put16(packet, 20, 53000)
        put16(packet, 22, 53)
        put32(packet, 24, seq)
        put32(packet, 28, ack)
        packet[32] = 0x50
        packet[33] = flags.toByte()
        put16(packet, 34, 64240)
        payload.copyInto(packet, 40)
        return TunPacket.parseDnsTcp(packet, packet.size)!!
    }

    private fun parseOutgoing(packet: ByteArray): Outgoing {
        val tcpOffset = 20
        val dataOffset = ((packet[tcpOffset + 12].toInt() and 0xF0) ushr 4) * 4
        val payload = packet.copyOfRange(tcpOffset + dataOffset, packet.size)
        return Outgoing(
            seq = read32(packet, tcpOffset + 4),
            ack = read32(packet, tcpOffset + 8),
            flags = packet[tcpOffset + 13].toInt() and 0x3F,
            payload = payload,
        )
    }

    @Test
    fun synDataAndFinProduceFramedDnsResponse() = runTest {
        val sent = ArrayList<ByteArray>()
        val receivedQueries = ArrayList<ByteArray>()
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler))
        val proxy = TcpDnsProxy(
            sendPacket = { sent.add(it) },
            processQuery = { query ->
                receivedQueries.add(query)
                query + byteArrayOf(0x7F)
            },
            scope = scope,
            ipv4Id = { 1 },
            nowMs = { 1000L },
        )

        // 1. SYN
        proxy.onPacket(clientPacket(seq = 100, ack = 0, flags = TunPacket.TCP_SYN, payload = ByteArray(0)))
        assertEquals(1, sent.size)
        val synAck = parseOutgoing(sent[0])
        assertEquals(TunPacket.TCP_SYN or TunPacket.TCP_ACK, synAck.flags)
        assertEquals(101L, synAck.ack)
        val serverSeq = synAck.seq
        assertEquals(0, synAck.payload.size)

        // 2. ACK + 带长度前缀的 DNS 查询
        val query = byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01)
        val frame = byteArrayOf(0, query.size.toByte()) + query
        proxy.onPacket(
            clientPacket(
                seq = 101,
                ack = (serverSeq + 1) and 0xFFFFFFFFL,
                flags = TunPacket.TCP_ACK or TunPacket.TCP_PSH,
                payload = frame,
            ),
        )
        advanceUntilIdle()

        assertEquals(1, receivedQueries.size)
        assertTrue(receivedQueries[0].contentEquals(query))

        // 输出顺序：ACK(数据) → 响应数据包 → FIN
        assertEquals(4, sent.size)
        val dataAck = parseOutgoing(sent[1])
        assertEquals(TunPacket.TCP_ACK, dataAck.flags)
        assertEquals(101L + frame.size, dataAck.ack)

        val responseOut = parseOutgoing(sent[2])
        assertEquals(TunPacket.TCP_ACK or TunPacket.TCP_PSH, responseOut.flags)
        assertEquals((serverSeq + 1) and 0xFFFFFFFFL, responseOut.seq)
        assertEquals(101L + frame.size, responseOut.ack)
        val expectedResponse = query + byteArrayOf(0x7F)
        assertNotNull(responseOut.payload)
        assertEquals(2 + expectedResponse.size, responseOut.payload.size)
        assertEquals((expectedResponse.size shr 8).toByte(), responseOut.payload[0])
        assertEquals((expectedResponse.size and 0xFF).toByte(), responseOut.payload[1])
        assertTrue(expectedResponse.contentEquals(responseOut.payload.copyOfRange(2, responseOut.payload.size)))

        val fin = parseOutgoing(sent[3])
        assertEquals(TunPacket.TCP_FIN or TunPacket.TCP_ACK, fin.flags)
        assertEquals(((serverSeq + 1) + 2 + expectedResponse.size) and 0xFFFFFFFFL, fin.seq)

        // 3. 重复数据包仅触发重复 ACK，不会重复处理查询
        proxy.onPacket(
            clientPacket(
                seq = 101,
                ack = (serverSeq + 1) and 0xFFFFFFFFL,
                flags = TunPacket.TCP_ACK,
                payload = frame,
            ),
        )
        advanceUntilIdle()
        assertEquals(1, receivedQueries.size)
    }

    @Test
    fun largeResponseIsSplitAcrossSegments() = runTest {
        val sent = ArrayList<ByteArray>()
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler))
        val proxy = TcpDnsProxy(
            sendPacket = { sent.add(it) },
            processQuery = { ByteArray(3000) { 0x5A } },
            scope = scope,
            ipv4Id = { 1 },
            mss = 1200,
            nowMs = { 1000L },
        )
        proxy.onPacket(clientPacket(seq = 1, ack = 0, flags = TunPacket.TCP_SYN, payload = ByteArray(0)))
        val serverSeq = parseOutgoing(sent[0]).seq
        proxy.onPacket(
            clientPacket(
                seq = 2,
                ack = (serverSeq + 1) and 0xFFFFFFFFL,
                flags = TunPacket.TCP_ACK or TunPacket.TCP_PSH,
                payload = byteArrayOf(0, 2, 0xAB.toByte(), 0xCD.toByte()),
            ),
        )
        advanceUntilIdle()

        val dataPackets = sent.drop(2).map { parseOutgoing(it) }.filter { it.payload.isNotEmpty() }
        assertEquals(3, dataPackets.size)
        assertTrue(dataPackets.all { it.payload.size <= 1200 })
        val assembled = ByteArrayOutputStream()
        dataPackets.forEach { assembled.write(it.payload) }
        val bytes = assembled.toByteArray()
        assertEquals(2 + 3000, bytes.size)
        assertEquals(3000, ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF))
        assertTrue(dataPackets.last().flags and TunPacket.TCP_PSH != 0)
        assertTrue(dataPackets[0].flags and TunPacket.TCP_PSH == 0)
    }
}
