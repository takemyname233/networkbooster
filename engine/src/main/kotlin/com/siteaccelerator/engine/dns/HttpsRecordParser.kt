package com.siteaccelerator.engine.dns

import com.siteaccelerator.engine.model.HttpsHint
import org.xbill.DNS.Message
import org.xbill.DNS.SVCBBase
import org.xbill.DNS.Section

/**
 * 解析 HTTPS(65)/SVCB(64) 应答：
 * 识别 alpn 中的 h3 声明与 ipv4hint/ipv6hint（仅作为候选 IP 的补充提示），
 * 若记录为 AliasMode（priority 0）则返回别名目标，由上层决定是否再查询一次。
 */
object HttpsRecordParser {
    fun parseHint(wire: ByteArray): HttpsHint? {
        return try {
            val message = Message(wire)
            if (message.rcode != 0) return null
            var h3 = false
            val hintIps = ArrayList<String>()
            var alias: String? = null
            for (record in message.getSection(Section.ANSWER)) {
                val svcb = record as? SVCBBase ?: continue
                if (svcb.svcPriority == 0) {
                    val target = svcb.targetName.toString(true).trimEnd('.').lowercase()
                    if (target.isNotEmpty() && target != ".") alias = target
                    continue
                }
                val alpn = svcb.getSvcParamValue(SVCBBase.ALPN) as? SVCBBase.ParameterAlpn
                if (alpn != null) {
                    val protocols = runCatching { alpn.values }.getOrNull().orEmpty()
                    if (protocols.any { it.equals("h3", ignoreCase = true) || it.startsWith("h3-", ignoreCase = true) }) {
                        h3 = true
                    }
                }
                val v4 = svcb.getSvcParamValue(SVCBBase.IPV4HINT) as? SVCBBase.ParameterIpv4Hint
                if (v4 != null) {
                    runCatching { v4.addresses }.getOrNull()?.forEach { address ->
                        address.hostAddress?.let { hintIps.add(it) }
                    }
                }
                val v6 = svcb.getSvcParamValue(SVCBBase.IPV6HINT) as? SVCBBase.ParameterIpv6Hint
                if (v6 != null) {
                    runCatching { v6.addresses }.getOrNull()?.forEach { address ->
                        address.hostAddress?.let { hintIps.add(it) }
                    }
                }
            }
            if (!h3 && hintIps.isEmpty() && alias == null) return null
            HttpsHint(h3 = h3, hintIps = hintIps.distinct(), targetName = alias)
        } catch (_: Exception) {
            null
        }
    }
}
