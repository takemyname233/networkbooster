package com.siteaccelerator.engine.util

import com.siteaccelerator.engine.model.AddressFamily
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

object IpFilters {
    fun filterPublicAddresses(ips: List<String>, family: AddressFamily, maxCount: Int = 8): List<String> {
        val result = LinkedHashSet<String>()
        for (raw in ips) {
            if (result.size >= maxCount) break
            val parsed = try {
                InetAddress.getByName(raw.trim())
            } catch (_: Exception) {
                continue
            }
            val familyMatches = when (family) {
                AddressFamily.IPV4 -> parsed is Inet4Address
                AddressFamily.IPV6 -> parsed is Inet6Address
            }
            if (!familyMatches) continue
            if (parsed.isAnyLocalAddress || parsed.isLoopbackAddress || parsed.isLinkLocalAddress ||
                parsed.isSiteLocalAddress || parsed.isMulticastAddress
            ) continue
            if (parsed is Inet4Address && isSharedAddressSpace(parsed.address)) continue
            if (parsed is Inet6Address && isUniqueLocal(parsed.address)) continue
            val hostAddress = parsed.hostAddress ?: continue
            result.add(hostAddress)
        }
        return result.toList()
    }

    private fun isSharedAddressSpace(address: ByteArray): Boolean {
        if (address.size != 4) return false
        val b0 = address[0].toInt() and 0xFF
        val b1 = address[1].toInt() and 0xFF
        return b0 == 100 && b1 in 64..127
    }

    private fun isUniqueLocal(address: ByteArray): Boolean {
        if (address.isEmpty()) return false
        return (address[0].toInt() and 0xFE) == 0xFC
    }
}
