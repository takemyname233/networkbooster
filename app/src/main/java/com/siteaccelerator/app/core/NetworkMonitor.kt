package com.siteaccelerator.app.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import com.siteaccelerator.engine.model.NetworkFingerprint
import com.siteaccelerator.engine.model.NetworkKind
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap

data class NetworkSnapshot(
    val available: Boolean,
    val kind: NetworkKind,
    val fingerprint: NetworkFingerprint,
    val dnsServers: List<InetAddress>,
    val ipv6Available: Boolean,
    val weak: Boolean,
    val privateDnsActive: Boolean,
    /** 私人 DNS 设为“指定主机名”（严格模式）时的主机名；自动/关闭时为 null。 */
    val privateDnsServerName: String?,
    val network: Network?,
) {
    val strictPrivateDns: Boolean
        get() = privateDnsActive && !privateDnsServerName.isNullOrBlank()

    companion object {
        fun unavailable(): NetworkSnapshot = NetworkSnapshot(
            available = false,
            kind = NetworkKind.OTHER,
            fingerprint = NetworkFingerprint(NetworkKind.OTHER, "none", "none", "none", false),
            dnsServers = emptyList(),
            ipv6Available = false,
            weak = false,
            privateDnsActive = false,
            privateDnsServerName = null,
            network = null,
        )
    }
}

/**
 * 只观察底层物理/蜂窝网络，显式排除本应用创建的 VPN 网络。
 * 不读取 SSID、不申请定位权限。
 */
class NetworkMonitor(context: Context) {
    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val entries = ConcurrentHashMap<Network, Entry>()
    private val _snapshot = MutableStateFlow(NetworkSnapshot.unavailable())
    val snapshot: StateFlow<NetworkSnapshot> = _snapshot.asStateFlow()
    @Volatile
    private var lastPreferred: Network? = null

    private data class Entry(
        val network: Network,
        var capabilities: NetworkCapabilities?,
        var linkProperties: LinkProperties?,
    )

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            updateEntry(network)
        }

        override fun onLost(network: Network) {
            entries.remove(network)
            if (lastPreferred == network) lastPreferred = null
            recompute()
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            entries.compute(network) { _, old ->
                (old ?: Entry(network, null, null)).copy(capabilities = networkCapabilities)
            }
            lastPreferred = network
            recompute()
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            entries.compute(network) { _, old ->
                (old ?: Entry(network, null, null)).copy(linkProperties = linkProperties)
            }
            recompute()
        }
    }

    init {
        seedFromAllNetworks()
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        runCatching { connectivityManager.registerNetworkCallback(request, callback) }
        recompute()
    }

    @Suppress("MissingPermission")
    private fun seedFromAllNetworks() {
        try {
            val active = connectivityManager.activeNetwork
            if (active != null) {
                val caps = connectivityManager.getNetworkCapabilities(active)
                if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                ) {
                    lastPreferred = active
                }
            }
            for (network in connectivityManager.allNetworks) {
                val caps = connectivityManager.getNetworkCapabilities(network)
                if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                ) {
                    entries[network] = Entry(
                        network = network,
                        capabilities = caps,
                        linkProperties = connectivityManager.getLinkProperties(network),
                    )
                }
            }
        } catch (_: Exception) {
            // 读取失败时等待回调刷新
        }
    }

    @Suppress("MissingPermission")
    private fun updateEntry(network: Network) {
        try {
            val caps = connectivityManager.getNetworkCapabilities(network)
            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            val lp = connectivityManager.getLinkProperties(network)
            entries[network] = Entry(network, caps, lp)
            lastPreferred = network
            recompute()
        } catch (_: Exception) {
            // 忽略瞬时错误
        }
    }

    private fun recompute() {
        val candidates = entries.values.filter { entry ->
            val caps = entry.capabilities ?: return@filter false
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }
        if (candidates.isEmpty()) {
            _snapshot.value = NetworkSnapshot.unavailable()
            return
        }
        val chosen = candidates.firstOrNull { it.network == lastPreferred }
            ?: candidates.maxByOrNull { entry ->
                val caps = entry.capabilities
                val validated = if (caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) 2 else 0
                val transport = when {
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> 2
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> 1
                    else -> 0
                }
                validated + transport
            }
            ?: return
        val caps = chosen.capabilities
        val lp = chosen.linkProperties ?: return
        val dnsServers = lp.dnsServers.filterNotNull()
        val kind = when {
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> NetworkKind.WIFI
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> NetworkKind.CELLULAR
            else -> NetworkKind.OTHER
        }
        val ipv6Available = lp.linkAddresses.any { link ->
            link.address is Inet6Address && !link.address.isLinkLocalAddress && !link.address.isLoopbackAddress
        } || dnsServers.any { it is Inet6Address && !it.isLinkLocalAddress }

        val gateways = try {
            lp.routes.filter { it.isDefaultRoute }.mapNotNull { it.gateway?.hostAddress }.sorted()
        } catch (_: Exception) {
            emptyList()
        }
        val dnsKey = dnsServers.mapNotNull { it.hostAddress }.sorted().joinToString(",").ifEmpty { "none" }
        val gatewayKey = gateways.joinToString(",").ifEmpty { lp.interfaceName ?: "none" }
        val fingerprint = NetworkFingerprint(
            kind = kind,
            interfaceName = lp.interfaceName ?: "unknown",
            gatewayKey = gatewayKey,
            dnsKey = dnsKey,
            ipv6 = ipv6Available,
        )
        val weak = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) != true
        val privateDns = try {
            lp.isPrivateDnsActive
        } catch (_: Exception) {
            false
        }
        val privateDnsName = try {
            lp.privateDnsServerName
        } catch (_: Exception) {
            null
        }
        _snapshot.value = NetworkSnapshot(
            available = true,
            kind = kind,
            fingerprint = fingerprint,
            dnsServers = dnsServers,
            ipv6Available = ipv6Available,
            weak = weak,
            privateDnsActive = privateDns,
            privateDnsServerName = privateDnsName,
            network = chosen.network,
        )
    }
}
