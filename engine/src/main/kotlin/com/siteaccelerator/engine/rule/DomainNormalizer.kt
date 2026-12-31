package com.siteaccelerator.engine.rule

import java.net.IDN
import java.util.Locale

object DomainNormalizer {
    data class NormalizedInput(
        val host: String,
        val registrableDomain: String?,
    )

    /**
     * 支持用户输入完整 URL 或裸域名，仅接受 http/https 协议与域名主机。
     * 返回 punycode 小写主机名；非法输入返回 null。
     */
    fun extractInputHost(input: String): String? {
        var text = input.trim()
        if (text.isEmpty()) return null

        val schemeIndex = text.indexOf("://")
        if (schemeIndex >= 0) {
            val scheme = text.substring(0, schemeIndex).lowercase(Locale.ROOT)
            if (scheme != "http" && scheme != "https") return null
            text = text.substring(schemeIndex + 3)
        }

        val endIndex = text.indexOfFirst { it == '/' || it == '?' || it == '#' }
        if (endIndex >= 0) text = text.substring(0, endIndex)

        val atIndex = text.lastIndexOf('@')
        if (atIndex >= 0) text = text.substring(atIndex + 1)

        if (text.startsWith("[")) {
            // 站点不接受 IPv6 字面量
            return null
        }

        val colonIndex = text.lastIndexOf(':')
        if (colonIndex >= 0) {
            val port = text.substring(colonIndex + 1)
            if (port.isNotEmpty() && port.all { it.isDigit() }) {
                text = text.substring(0, colonIndex)
            } else {
                return null
            }
        }

        return normalizeHost(text)
    }

    fun normalizeHost(raw: String): String? {
        val host = raw.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (host.isEmpty()) return null
        val ascii = try {
            IDN.toASCII(host, IDN.ALLOW_UNASSIGNED)
        } catch (_: Exception) {
            return null
        }.lowercase(Locale.ROOT)
        if (!isValidHost(ascii)) return null
        return ascii
    }

    fun analyze(input: String): NormalizedInput? {
        val host = extractInputHost(input) ?: return null
        if (isIpLiteral(host)) return null
        val registrable = registrableDomain(host) ?: return null
        return NormalizedInput(host, registrable)
    }

    fun registrableDomain(host: String): String? {
        val normalized = normalizeHost(host) ?: return null
        if (isIpLiteral(normalized)) return null
        return PublicSuffixList.get().registrableDomain(normalized)
    }

    fun isValidHost(host: String): Boolean {
        if (host.isEmpty() || host.length > 253) return false
        if (isIpLiteral(host)) return false
        val labels = host.split('.')
        if (labels.size < 2) return false
        for (label in labels) {
            if (label.isEmpty() || label.length > 63) return false
            if (label.startsWith("-") || label.endsWith("-")) return false
            if (label.any { !(it in 'a'..'z' || it in '0'..'9' || it == '-') }) return false
        }
        if (labels.last().all { it.isDigit() }) return false
        return true
    }

    fun isIpLiteral(host: String): Boolean {
        val h = host.trim('[', ']')
        if (h.contains(':')) {
            return h.all { it in "0123456789abcdefABCDEF:" } && h.count { it == ':' } >= 2
        }
        val parts = h.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.isNotEmpty() && p.all { it.isDigit() } && (p.toIntOrNull() in 0..255) }
    }
}
