package com.siteaccelerator.engine.dns

import com.siteaccelerator.engine.model.AddressFamily
import com.siteaccelerator.engine.model.UpstreamAddressAnswer
import org.xbill.DNS.AAAARecord
import org.xbill.DNS.ARecord
import org.xbill.DNS.DClass
import org.xbill.DNS.Flags
import org.xbill.DNS.Message
import org.xbill.DNS.Name
import org.xbill.DNS.Rcode
import org.xbill.DNS.Record
import org.xbill.DNS.Section
import org.xbill.DNS.Type
import java.net.InetAddress

data class DnsQuery(
    val id: Int,
    val qname: String,
    val qtype: Int,
    val recursionDesired: Boolean,
    val maxUdpPayload: Int,
    val raw: ByteArray,
) {
    val isAddressQuery: Boolean
        get() = qtype == Type.A || qtype == Type.AAAA

    val family: AddressFamily?
        get() = when (qtype) {
            Type.A -> AddressFamily.IPV4
            Type.AAAA -> AddressFamily.IPV6
            else -> null
        }
}

object DnsCodec {
    fun buildQuery(qname: String, qtype: Int): ByteArray {
        val name = Name.fromString("${qname.trimEnd('.')}.")
        val message = Message.newQuery(Record.newRecord(name, qtype, DClass.IN))
        return message.toWire()
    }

    fun parseQuery(wire: ByteArray): DnsQuery? {
        return try {
            val message = Message(wire)
            if (message.header.getFlag(Flags.QR.toInt())) return null
            if (message.header.getOpcode() != 0) return null
            val question = message.getQuestion() ?: return null
            val qname = question.name.toString(true).lowercase().trimEnd('.')
            if (qname.isEmpty()) return null
            val opt = message.getOPT()
            val maxUdp = opt?.payloadSize?.coerceIn(512, 3900) ?: 512
            DnsQuery(
                id = message.header.getID(),
                qname = qname,
                qtype = question.type,
                recursionDesired = message.header.getFlag(Flags.RD.toInt()),
                maxUdpPayload = maxUdp,
                raw = wire,
            )
        } catch (_: Exception) {
            null
        }
    }

    fun parseAddressAnswer(wire: ByteArray, family: AddressFamily): UpstreamAddressAnswer? {
        return try {
            val message = Message(wire)
            val answers = message.getSection(Section.ANSWER)
            val ips = ArrayList<String>()
            var minTtl = Int.MAX_VALUE
            for (record in answers) {
                when (record) {
                    is ARecord -> if (family == AddressFamily.IPV4) {
                        ips.add(record.address.hostAddress)
                        minTtl = minOf(minTtl, record.getTTL().toInt())
                    }

                    is AAAARecord -> if (family == AddressFamily.IPV6) {
                        ips.add(record.address.hostAddress)
                        minTtl = minOf(minTtl, record.getTTL().toInt())
                    }
                }
            }
            if (minTtl == Int.MAX_VALUE) minTtl = 30
            UpstreamAddressAnswer(
                rcode = message.getRcode(),
                ips = ips.distinct(),
                minTtlSec = minTtl.coerceAtLeast(0),
                truncated = message.header.getFlag(Flags.TC.toInt()),
            )
        } catch (_: Exception) {
            null
        }
    }

    /**
     * 构造只包含选中地址的 A/AAAA 应答。
     * 客户端未声明 EDNS 且应答超过 512 字节时置 TC 并清空答案，交给上层回退或客户端处理。
     */
    fun buildAddressResponse(
        query: DnsQuery,
        ips: List<String>,
        family: AddressFamily,
        ttlSec: Int,
    ): ByteArray {
        return try {
            val response = Message(query.id)
            val header = response.header
            header.setFlag(Flags.QR.toInt())
            if (query.recursionDesired) header.setFlag(Flags.RD.toInt())
            header.setFlag(Flags.RA.toInt())
            val owner = Name.fromString("${query.qname}.")
            val questionRecord = Record.newRecord(owner, query.qtype, DClass.IN)
            response.addRecord(questionRecord, Section.QUESTION)
            val ttl = ttlSec.coerceAtLeast(0).toLong()
            for (ip in ips.distinct()) {
                val address = InetAddress.getByName(ip)
                val record: Record = when (family) {
                    AddressFamily.IPV4 -> ARecord(owner, DClass.IN, ttl, address)
                    AddressFamily.IPV6 -> AAAARecord(owner, DClass.IN, ttl, address)
                }
                response.addRecord(record, Section.ANSWER)
            }
            val wire = response.toWire()
            if (wire.size > query.maxUdpPayload) {
                response.removeAllRecords(Section.ANSWER)
                header.setFlag(Flags.TC.toInt())
                response.toWire()
            } else {
                wire
            }
        } catch (_: Exception) {
            buildErrorResponse(query, Rcode.SERVFAIL)
        }
    }

    fun buildErrorResponse(query: DnsQuery, rcode: Int): ByteArray {
        return try {
            val response = Message(query.id)
            val header = response.header
            header.setFlag(Flags.QR.toInt())
            if (query.recursionDesired) header.setFlag(Flags.RD.toInt())
            header.setFlag(Flags.RA.toInt())
            header.setRcode(rcode)
            val owner = Name.fromString("${query.qname}.")
            response.addRecord(Record.newRecord(owner, query.qtype, DClass.IN), Section.QUESTION)
            response.toWire()
        } catch (_: Exception) {
            // 最后兜底：最小化 SERVFAIL 头（12 字节）
            byteArrayOf(
                (query.id shr 8).toByte(), (query.id and 0xFF).toByte(),
                0x81.toByte(), 0x82.toByte(),
                0, 0, 0, 0, 0, 0, 0, 0,
            )
        }
    }

    /**
     * 把上游原始应答裁剪到客户端 UDP 负载上限内；超出则置 TC 并逐级删减记录。
     */
    fun fitResponseForClient(query: DnsQuery, wire: ByteArray): ByteArray {
        if (wire.size <= query.maxUdpPayload) return wire
        return try {
            val message = Message(wire)
            message.header.setFlag(Flags.TC.toInt())
            for (section in intArrayOf(Section.ADDITIONAL, Section.AUTHORITY, Section.ANSWER)) {
                if (message.toWire().size <= query.maxUdpPayload) break
                message.removeAllRecords(section)
            }
            message.toWire()
        } catch (_: Exception) {
            buildErrorResponse(query, Rcode.SERVFAIL)
        }
    }
}
