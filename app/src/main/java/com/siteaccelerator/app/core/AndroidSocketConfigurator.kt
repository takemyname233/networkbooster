package com.siteaccelerator.app.core

import android.net.Network
import com.siteaccelerator.engine.net.SocketConfigurator
import java.net.DatagramSocket
import java.net.Socket

interface SocketProtector {
    fun protectSocket(socket: Socket): Boolean
    fun protectDatagramSocket(socket: DatagramSocket): Boolean
}

/**
 * 探测与上游解析使用的 socket 全部绑定到底层网络；
 * 若 VPN 正在运行，再通过 VpnService.protect 显式绕开 TUN，避免回环。
 */
class AndroidSocketConfigurator(
    private val network: Network?,
    private val protector: SocketProtector?,
) : SocketConfigurator {
    override fun configure(socket: Socket) {
        val currentProtector = protector
        if (currentProtector != null) {
            runCatching { currentProtector.protectSocket(socket) }
        }
        val currentNetwork = network
        if (currentNetwork != null) {
            runCatching { currentNetwork.bindSocket(socket) }
        }
    }

    override fun configure(socket: DatagramSocket) {
        val currentProtector = protector
        if (currentProtector != null) {
            runCatching { currentProtector.protectDatagramSocket(socket) }
        }
        val currentNetwork = network
        if (currentNetwork != null) {
            runCatching { currentNetwork.bindSocket(socket) }
        }
    }
}
