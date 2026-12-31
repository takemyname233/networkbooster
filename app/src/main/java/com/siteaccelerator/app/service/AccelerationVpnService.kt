package com.siteaccelerator.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.siteaccelerator.app.AcceleratorApplication
import com.siteaccelerator.app.MainActivity
import com.siteaccelerator.app.R
import com.siteaccelerator.app.core.SocketProtector
import com.siteaccelerator.app.core.VpnState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

/**
 * DNS-only VpnService：
 * 仅分配虚拟 TUN 地址并把虚拟 DNS 地址的单主机路由加入 VPN，
 * 正文流量不经过本服务，也不做任何 TLS 解密或代理。
 */
class AccelerationVpnService : VpnService(), SocketProtector {
    companion object {
        const val ACTION_START = "com.siteaccelerator.app.action.START"
        const val ACTION_STOP = "com.siteaccelerator.app.action.STOP"
        private const val CHANNEL_ID = "acceleration_service"
        private const val NOTIFICATION_ID = 1001

        fun startIntent(context: Context): Intent =
            Intent(context, AccelerationVpnService::class.java).setAction(ACTION_START)

        fun stopIntent(context: Context): Intent =
            Intent(context, AccelerationVpnService::class.java).setAction(ACTION_STOP)
    }

    private val runtime by lazy { (application as AcceleratorApplication).runtime }
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val ipv4Id = AtomicInteger(1)
    private val writeLock = Any()
    @Volatile
    private var running = false
    private var foregroundStarted = false
    private var tunInterface: ParcelFileDescriptor? = null
    private var tunOutput: FileOutputStream? = null
    private var readJob: Job? = null
    private val tcpProxy by lazy {
        TcpDnsProxy(
            sendPacket = { packet -> writePacket(packet) },
            processQuery = { wire -> handleQuery(wire, overTcp = true) },
            scope = serviceScope,
            ipv4Id = { ipv4Id.getAndIncrement() },
        )
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelf()
                return START_NOT_STICKY
            }

            ACTION_START, null -> startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        if (running) return
        VpnState.setError(null)
        try {
            startForegroundCompat()
        } catch (_: Exception) {
            VpnState.setError(getString(R.string.vpn_start_failed))
            stopSelf()
            return
        }

        val snapshot = runtime.networkMonitor.snapshot.value
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(4096)
            .addAddress(TunPacket.FAKE_TUN_V4, 30)
            .addDnsServer(TunPacket.FAKE_DNS_V4)
            .addRoute(TunPacket.FAKE_DNS_V4, 32)

        if (snapshot.ipv6Available) {
            builder.addAddress(TunPacket.FAKE_TUN_V6, 126)
            builder.addDnsServer(TunPacket.FAKE_DNS_V6)
            builder.addRoute(TunPacket.FAKE_DNS_V6, 128)
        }

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
            // 忽略：路由本身只含虚拟 DNS 地址，不会回环正文
        }
        snapshot.network?.let { network ->
            runCatching { builder.setUnderlyingNetworks(arrayOf(network)) }
        }

        val pfd = try {
            builder.establish()
        } catch (_: Exception) {
            null
        }
        if (pfd == null) {
            VpnState.setError(getString(R.string.vpn_start_failed))
            stopVpn()
            stopSelf()
            return
        }

        tunInterface = pfd
        tunOutput = FileOutputStream(pfd.fileDescriptor)
        running = true
        VpnState.setRunning(true)
        readJob = serviceScope.launch { readLoop(pfd) }
    }

    private suspend fun readLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buffer = ByteArray(4096)
        val querySemaphore = Semaphore(24)
        while (running) {
            val length = try {
                input.read(buffer)
            } catch (_: Exception) {
                -1
            }
            if (length <= 0) {
                if (!running) break
                continue
            }
            // UDP 53
            val udp = TunPacket.parseDnsUdp(buffer, length)
            if (udp != null) {
                if (!isFakeDnsAddress(udp.destinationAddress)) continue
                serviceScope.launch {
                    querySemaphore.withPermit {
                        val response = handleQuery(udp.payload, overTcp = false) ?: return@withPermit
                        writePacket(TunPacket.buildUdpResponse(udp, response, ipv4Id.getAndIncrement()))
                    }
                }
                continue
            }
            // TCP 53（UDP 截断或大报文时系统解析器会回退到 TCP）
            val tcp = TunPacket.parseDnsTcp(buffer, length)
            if (tcp != null) {
                if (!isFakeDnsAddress(tcp.destinationAddress)) continue
                tcpProxy.onPacket(tcp)
            }
        }
    }

    private fun isFakeDnsAddress(address: ByteArray): Boolean {
        return address.contentEquals(TunPacket.fakeDnsV4Bytes) || address.contentEquals(TunPacket.fakeDnsV6Bytes)
    }

    /**
     * 所有 DNS 查询统一入口。优选引擎出现未预期异常时，按回退链约定停止接管并恢复系统 DNS，
     * 避免继续劫持解析导致无法上网。
     */
    private suspend fun handleQuery(wire: ByteArray, overTcp: Boolean): ByteArray? {
        return try {
            runtime.orchestrator.processQuery(wire, this, overTcp)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            onEngineFailure(e, wire)
            null
        }
    }

    private fun onEngineFailure(error: Throwable, wire: ByteArray) {
        val host = runCatching {
            com.siteaccelerator.engine.dns.DnsCodec.parseQuery(wire)?.qname
        }.getOrNull()
        runtime.orchestrator.recordEngineError(
            host = host,
            detail = "优选引擎异常（${error.javaClass.simpleName}），已停止 DNS 接管并恢复系统 DNS",
        )
        VpnState.setError(getString(R.string.vpn_engine_error))
        stopVpn()
        stopSelf()
    }

    private fun writePacket(packet: ByteArray) {
        val output = tunOutput ?: return
        synchronized(writeLock) {
            runCatching {
                output.write(packet)
                output.flush()
            }
        }
    }

    private fun startForegroundCompat() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        foregroundStarted = true
    }

    private fun buildNotification(): Notification {
        val contentIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            stopIntent(this),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(getString(R.string.notification_text))
            .setOngoing(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(contentIntent)
            .addAction(0, getString(R.string.notification_stop), stopIntent)
            .build()
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.notification_channel_desc)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun stopVpn() {
        running = false
        VpnState.setRunning(false)
        readJob?.cancel()
        readJob = null
        tcpProxy.clear()
        runCatching { tunOutput?.close() }
        tunOutput = null
        runCatching { tunInterface?.close() }
        tunInterface = null
        if (foregroundStarted) {
            runCatching { stopForeground(Service.STOP_FOREGROUND_REMOVE) }
            foregroundStarted = false
        }
    }

    override fun onRevoke() {
        stopVpn()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun protectSocket(socket: Socket): Boolean {
        return try {
            protect(socket)
        } catch (_: Exception) {
            false
        }
    }

    override fun protectDatagramSocket(socket: DatagramSocket): Boolean {
        return try {
            protect(socket)
        } catch (_: Exception) {
            false
        }
    }
}
