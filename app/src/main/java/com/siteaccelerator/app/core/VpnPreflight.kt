package com.siteaccelerator.app.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.provider.Settings

/**
 * 开启接管前的系统状态检测：其他 VPN、系统“始终开启的 VPN/无 VPN 时阻止连接”、严格模式私人 DNS。
 * 只做提示与引导，不修改任何系统设置，也不静默抢占已有 VPN。
 */
data class PreflightReport(
    val otherVpnActive: Boolean,
    val alwaysOnVpnConfigured: Boolean,
    val alwaysOnLockdown: Boolean,
    val strictPrivateDns: Boolean,
    val privateDnsServerName: String?,
) {
    val hasConflict: Boolean
        get() = otherVpnActive || alwaysOnVpnConfigured || alwaysOnLockdown || strictPrivateDns
}

object VpnPreflight {
    fun inspect(context: Context, snapshot: NetworkSnapshot): PreflightReport {
        val appContext = context.applicationContext
        val otherVpn = detectOtherVpn(appContext)
        val alwaysOnApp = runCatching {
            Settings.Secure.getString(appContext.contentResolver, "always_on_vpn_app")
        }.getOrNull()
        val lockdown = runCatching {
            Settings.Secure.getInt(appContext.contentResolver, "always_on_vpn_lockdown", 0) == 1
        }.getOrDefault(false)
        return PreflightReport(
            otherVpnActive = otherVpn,
            alwaysOnVpnConfigured = !alwaysOnApp.isNullOrBlank(),
            alwaysOnLockdown = lockdown,
            strictPrivateDns = snapshot.strictPrivateDns,
            privateDnsServerName = snapshot.privateDnsServerName,
        )
    }

    private fun detectOtherVpn(context: Context): Boolean {
        if (VpnState.running.value) return false
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val active = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(active) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (_: Exception) {
            false
        }
    }
}
