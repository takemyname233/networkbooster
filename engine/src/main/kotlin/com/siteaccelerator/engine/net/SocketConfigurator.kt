package com.siteaccelerator.engine.net

import java.net.DatagramSocket
import java.net.Socket

/**
 * 由宿主机（Android 端）实现：把探测/上游 socket 绑定到底层网络并绕开 VPN。
 * 纯 JVM 单测可不提供实现。
 */
interface SocketConfigurator {
    fun configure(socket: Socket)
    fun configure(socket: DatagramSocket)
}
