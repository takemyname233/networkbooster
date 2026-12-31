package com.siteaccelerator.app.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.util.Random

/**
 * TUN 内 TCP 53 的最小 DNS-over-TCP 代理。
 *
 * 系统解析器在 UDP 应答截断或报文较大时会回退到 TCP 53；这里在用户态完成
 * SYN/SYN-ACK、长度前缀分帧（RFC 1035 §4.2.2）、按 MSS 分片回写、FIN 收尾，
 * DNS 报文本身仍交给 [processQuery]（与 UDP 查询走同一条规则与优选链路）。
 * 不支持窗口缩放、SACK 等选项；TUN 为本地点对点链路，丢包与乱序极少，
 * 对重传/乱序只做最小处理（重传重复 ACK，乱序丢弃并等待重传）。
 */
class TcpDnsProxy(
    private val sendPacket: (ByteArray) -> Unit,
    private val processQuery: suspend (ByteArray) -> ByteArray?,
    private val scope: CoroutineScope,
    private val ipv4Id: () -> Int,
    private val mss: Int = 1200,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val random: Random = Random(),
) {
    private val lock = Any()
    private val sessions = HashMap<String, Session>()
    private var lastCleanupMs = 0L

    private class Session(
        val key: String,
        val version: Int,
        val clientAddress: ByteArray,
        val clientPort: Int,
        var serverSeq: Long,
        var clientNextSeq: Long,
        var finSent: Boolean = false,
        var pendingQueries: Int = 0,
        var lastActivityMs: Long,
        val rx: ByteArrayOutputStream = ByteArrayOutputStream(),
    )

    fun onPacket(packet: TunPacket.TcpDnsPacket) {
        synchronized(lock) {
            val now = nowMs()
            cleanupIfNeeded(now)
            val key = connectionKey(packet)
            val flags = packet.flags
            val isSyn = (flags and TunPacket.TCP_SYN) != 0 && (flags and TunPacket.TCP_ACK) == 0
            val isRst = (flags and TunPacket.TCP_RST) != 0

            if (isRst) {
                sessions.remove(key)
                return
            }
            if (isSyn) {
                val session = Session(
                    key = key,
                    version = packet.version,
                    clientAddress = packet.sourceAddress,
                    clientPort = packet.sourcePort,
                    serverSeq = 1_000_000_000L + random.nextInt(1_000_000_000),
                    clientNextSeq = (packet.seq + 1) and MASK32,
                    lastActivityMs = now,
                )
                sessions[key] = session
                sendTcp(
                    session,
                    seq = session.serverSeq,
                    ack = session.clientNextSeq,
                    flags = TunPacket.TCP_SYN or TunPacket.TCP_ACK,
                )
                session.serverSeq = (session.serverSeq + 1) and MASK32
                return
            }

            val session = sessions[key] ?: return
            session.lastActivityMs = now
            val ackOnly = packet.payload.isEmpty() && (flags and TunPacket.TCP_FIN) == 0
            if (ackOnly) {
                // 纯 ACK：无需应答；若客户端已发 FIN 则回收会话
                return
            }

            if (packet.payload.isNotEmpty()) {
                val diff = seqDiff(packet.seq, session.clientNextSeq)
                if (diff == 0L) {
                    session.rx.write(packet.payload)
                    session.clientNextSeq = (session.clientNextSeq + packet.payload.size) and MASK32
                    sendAck(session)
                    dispatchCompleteMessages(session)
                } else {
                    // 重传或乱序：重复累积 ACK，等待对端重传缺失数据
                    sendAck(session)
                }
            }

            if ((flags and TunPacket.TCP_FIN) != 0) {
                session.clientNextSeq = (session.clientNextSeq + 1) and MASK32
                sendAck(session)
                if (!session.finSent && session.pendingQueries == 0) {
                    sendFin(session)
                }
                sessions.remove(key)
            }
        }
    }

    /** 服务停止时清空全部会话，避免协程回写已关闭的 TUN。 */
    fun clear() {
        synchronized(lock) { sessions.clear() }
    }

    private fun dispatchCompleteMessages(session: Session) {
        while (true) {
            val buffer = session.rx.toByteArray()
            if (buffer.size < 2) return
            val length = ((buffer[0].toInt() and 0xFF) shl 8) or (buffer[1].toInt() and 0xFF)
            if (length <= 0 || length > 65535) {
                session.rx.reset()
                return
            }
            if (buffer.size < 2 + length) return
            val query = buffer.copyOfRange(2, 2 + length)
            val remainder = buffer.copyOfRange(2 + length, buffer.size)
            session.rx.reset()
            session.rx.write(remainder)
            session.pendingQueries += 1
            scope.launch {
                val response = try {
                    processQuery(query)
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (_: Exception) {
                    null
                }
                if (response != null) {
                    sendDnsResponse(session, response)
                } else {
                    finishQuery(session)
                }
            }
        }
    }

    private fun sendDnsResponse(session: Session, response: ByteArray) {
        synchronized(lock) {
            if (sessions[session.key] !== session || session.finSent) return
            val frame = ByteArray(2 + response.size)
            frame[0] = ((response.size shr 8) and 0xFF).toByte()
            frame[1] = (response.size and 0xFF).toByte()
            response.copyInto(frame, 2)
            var offset = 0
            while (offset < frame.size) {
                val chunkSize = minOf(mss, frame.size - offset)
                val chunk = frame.copyOfRange(offset, offset + chunkSize)
                offset += chunkSize
                val isLast = offset >= frame.size
                sendTcp(
                    session,
                    seq = session.serverSeq,
                    ack = session.clientNextSeq,
                    flags = TunPacket.TCP_ACK or if (isLast) TunPacket.TCP_PSH else 0,
                    payload = chunk,
                )
                session.serverSeq = (session.serverSeq + chunkSize) and MASK32
            }
            session.lastActivityMs = nowMs()
            finishQuery(session)
        }
    }

    private fun finishQuery(session: Session) {
        synchronized(lock) {
            session.pendingQueries = (session.pendingQueries - 1).coerceAtLeast(0)
            if (session.pendingQueries == 0 && !session.finSent && sessions[session.key] === session) {
                sendFin(session)
            }
        }
    }

    private fun sendFin(session: Session) {
        if (session.finSent) return
        sendTcp(
            session,
            seq = session.serverSeq,
            ack = session.clientNextSeq,
            flags = TunPacket.TCP_FIN or TunPacket.TCP_ACK,
        )
        session.serverSeq = (session.serverSeq + 1) and MASK32
        session.finSent = true
    }

    private fun sendAck(session: Session) {
        sendTcp(
            session,
            seq = session.serverSeq,
            ack = session.clientNextSeq,
            flags = TunPacket.TCP_ACK,
        )
    }

    private fun sendTcp(
        session: Session,
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray = ByteArray(0),
    ) {
        val packet = TunPacket.buildTcpResponse(
            version = session.version,
            destinationAddress = session.clientAddress,
            destinationPort = session.clientPort,
            seq = seq,
            ack = ack,
            flags = flags,
            payload = payload,
            ipv4Id = if (session.version == 4) ipv4Id() else 0,
        )
        sendPacket(packet)
    }

    private fun cleanupIfNeeded(now: Long) {
        if (now - lastCleanupMs < CLEANUP_INTERVAL_MS && sessions.size < MAX_SESSIONS) return
        lastCleanupMs = now
        sessions.entries.removeIf { now - it.value.lastActivityMs > SESSION_TIMEOUT_MS }
        if (sessions.size >= MAX_SESSIONS) {
            val oldest = sessions.entries.minByOrNull { it.value.lastActivityMs }
            if (oldest != null) sessions.remove(oldest.key)
        }
    }

    private fun connectionKey(packet: TunPacket.TcpDnsPacket): String {
        val address = InetAddress.getByAddress(packet.sourceAddress).hostAddress ?: "unknown"
        return "${packet.version}|$address|${packet.sourcePort}"
    }

    private companion object {
        const val MASK32 = 0xFFFFFFFFL
        const val CLEANUP_INTERVAL_MS = 5_000L
        const val SESSION_TIMEOUT_MS = 15_000L
        const val MAX_SESSIONS = 64

        /** 32 位序号差值：>0 表示超前（乱序），<0 表示重复/过期。 */
        fun seqDiff(a: Long, b: Long): Long {
            val diff = (a - b) and MASK32
            return if (diff >= 0x80000000L) diff - 0x100000000L else diff
        }
    }
}
