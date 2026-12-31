package com.siteaccelerator.engine.probe

import com.siteaccelerator.engine.model.Candidate
import com.siteaccelerator.engine.model.DownloadResult
import com.siteaccelerator.engine.model.ProbePolicy
import com.siteaccelerator.engine.model.ProbeResult
import com.siteaccelerator.engine.model.QuicProbeResult
import com.siteaccelerator.engine.model.TcpSample
import com.siteaccelerator.engine.model.TlsResult
import com.siteaccelerator.engine.net.SocketConfigurator
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import kotlin.math.abs
import kotlin.math.max

/**
 * 候选 IP 探测：
 * 阶段一：并行 TCP 连通（RTT 样本）→ TLS 握手（真实 SNI、证书与主机名校验）。
 * 阶段二：对阶段一排名靠前的候选（以及当前粘性选中项）做分段 HTTPS 下载测速。
 * 所有连接均从本机直发目标 IP，不经过任何中转，也不触碰正文业务流量。
 */
class CandidateProber(
    private val configurator: SocketConfigurator? = null,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val quicProber = QuicProber(configurator)

    /**
     * @param h3 站点 HTTPS/SVCB 记录是否声明 h3；为 true 时对通过阶段一的候选追加 UDP 443 轻量探测，
     *           结果仅用于优选参考，不改变硬门槛（仍以 TCP/TLS 为准）。
     */
    suspend fun measure(
        host: String,
        candidates: List<Candidate>,
        policy: ProbePolicy,
        probeUrl: String?,
        preferredIp: String? = null,
        nowMs: Long = System.currentTimeMillis(),
        h3: Boolean = false,
    ): List<ProbeResult> = coroutineScope {
        val limited = candidates.take(policy.maxCandidates)
        if (limited.isEmpty()) return@coroutineScope emptyList()

        val semaphore = Semaphore(policy.concurrency.coerceAtLeast(1))
        val phaseOne = limited.map { candidate ->
            async(ioDispatcher) {
                semaphore.withPermit { probePhaseOne(host, candidate, policy, nowMs) }
            }
        }.awaitAll()

        val passing = phaseOne.filter { it.gatePassed }
        val measured = if (h3 && passing.isNotEmpty()) {
            val quicTimeouts = policy.connectTimeoutMs.coerceIn(400L, 900L)
            val quicResults: Map<String, QuicProbeResult> = withContext(ioDispatcher) {
                passing.map { probe ->
                    async { probe.candidate.ip to quicProber.probe(probe.candidate.ip, quicTimeouts) }
                }.awaitAll().toMap()
            }
            phaseOne.map { result ->
                quicResults[result.candidate.ip]?.let { result.copy(quic = it) } ?: result
            }
        } else {
            phaseOne
        }

        if (passing.isEmpty() || !policy.allowDownload || policy.maxDownloadCandidates <= 0) {
            return@coroutineScope measured
        }

        val sortedPassing = passing.sortedWith(
            compareBy<ProbeResult>(
                { (it.rttMedianMs ?: Double.MAX_VALUE) + (it.tlsMs ?: 0.0) },
                { it.candidate.ip },
            ),
        )
        val targets = sortedPassing.take(policy.maxDownloadCandidates).toMutableList()
        if (preferredIp != null) {
            val preferred = passing.firstOrNull { it.candidate.ip == preferredIp }
            if (preferred != null && targets.none { it.candidate.ip == preferredIp }) {
                if (targets.size >= policy.maxDownloadCandidates) {
                    targets.removeAt(targets.size - 1)
                }
                targets.add(preferred)
            }
        }

        val downloadMap: Map<String, DownloadResult> = withContext(ioDispatcher) {
            targets.map { probe ->
                async {
                    probe.candidate.ip to downloadProbe(host, probe.candidate.ip, probeUrl, policy)
                }
            }.awaitAll().toMap()
        }

        measured.map { result ->
            val download = downloadMap[result.candidate.ip]
            if (download != null) {
                result.copy(
                    download = download,
                    throughputBps = download.throughputBps?.takeIf { download.success },
                )
            } else {
                result
            }
        }
    }

    private fun probePhaseOne(
        host: String,
        candidate: Candidate,
        policy: ProbePolicy,
        nowMs: Long,
    ): ProbeResult {
        val samples = ArrayList<TcpSample>()
        repeat(policy.rttSamples.coerceAtLeast(1)) {
            samples.add(tcpConnect(candidate.ip, policy.connectTimeoutMs))
        }
        val successes = samples.filter { it.success && it.rttMs != null }
        if (successes.isEmpty()) {
            return ProbeResult(
                candidate = candidate,
                tcpSamples = samples,
                tls = null,
                gatePassed = false,
                gateReason = "TCP 连接失败",
                measuredAt = nowMs,
            )
        }
        val rtts = successes.mapNotNull { it.rttMs }
        val medianRtt = median(rtts)
        val jitter = if (rtts.size >= 2) median(rtts.map { abs(it - medianRtt) }) else 0.0
        val tls = tlsHandshake(host, candidate.ip, policy.tlsTimeoutMs)
        return ProbeResult(
            candidate = candidate,
            tcpSamples = samples,
            tls = tls,
            gatePassed = tls.success,
            gateReason = if (tls.success) null else "TLS 握手失败",
            rttMedianMs = medianRtt,
            jitterMs = jitter,
            tlsMs = tls.handshakeMs,
            measuredAt = nowMs,
        )
    }

    private fun tcpConnect(ip: String, timeoutMs: Long): TcpSample {
        val socket = Socket()
        val start = System.nanoTime()
        return try {
            configurator?.configure(socket)
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(ip, 443), timeoutMs.coerceIn(50, Int.MAX_VALUE.toLong()).toInt())
            TcpSample(true, (System.nanoTime() - start) / 1_000_000.0)
        } catch (e: Exception) {
            TcpSample(false, null, e.javaClass.simpleName)
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun tlsHandshake(host: String, ip: String, timeoutMs: Long): TlsResult {
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        val start = System.nanoTime()
        return try {
            raw = Socket()
            configurator?.configure(raw)
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(ip, 443), timeoutMs.coerceIn(50, Int.MAX_VALUE.toLong()).toInt())
            val factory = SSLContext.getDefault().socketFactory
            ssl = factory.createSocket(raw, host, 443, true) as SSLSocket
            ssl.soTimeout = timeoutMs.coerceIn(50, Int.MAX_VALUE.toLong()).toInt()
            val params = ssl.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            params.serverNames = listOf(SNIHostName(host))
            ssl.sslParameters = params
            ssl.startHandshake()
            TlsResult(
                success = true,
                handshakeMs = (System.nanoTime() - start) / 1_000_000.0,
                protocol = ssl.session.protocol,
            )
        } catch (e: Exception) {
            TlsResult(false, null, error = e.javaClass.simpleName)
        } finally {
            runCatching { ssl?.close() }
            runCatching { raw?.close() }
        }
    }

    private fun downloadProbe(
        host: String,
        ip: String,
        customProbeUrl: String?,
        policy: ProbePolicy,
    ): DownloadResult {
        if (!policy.allowDownload || policy.downloadBytes <= 0) {
            return DownloadResult(false, error = "下载测速已关闭")
        }
        val paths = probePaths(customProbeUrl)
        var last = DownloadResult(false, error = "无可用探测路径")
        for (path in paths) {
            val result = httpRangeProbe(host, ip, path, policy)
            last = result
            if (result.success && (result.httpStatus == 200 || result.httpStatus == 206)) {
                return result
            }
            if (result.httpStatus in 300..399) break
        }
        return last
    }

    private fun probePaths(customProbeUrl: String?): List<String> {
        val customPath = customProbeUrl?.let { raw ->
            try {
                val uri = URI(raw)
                if (uri.host == null) {
                    null
                } else {
                    val path = uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
                    if (uri.rawQuery != null) "$path?${uri.rawQuery}" else path
                }
            } catch (_: Exception) {
                null
            }
        }
        // 优先自定义探测 URL（仅取其路径，SNI/Host 仍为被查询主机以保证证书匹配），失败再按小资源顺序回退
        return (listOfNotNull(customPath) + DEFAULT_PROBE_PATHS).distinct()
    }

    private fun httpRangeProbe(
        host: String,
        ip: String,
        path: String,
        policy: ProbePolicy,
    ): DownloadResult {
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        val timeoutMs = policy.downloadTimeoutMs.coerceAtLeast(300)
        return try {
            raw = Socket()
            configurator?.configure(raw)
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(ip, 443), policy.connectTimeoutMs.coerceIn(50, Int.MAX_VALUE.toLong()).toInt())
            val factory = SSLContext.getDefault().socketFactory
            ssl = factory.createSocket(raw, host, 443, true) as SSLSocket
            ssl.soTimeout = timeoutMs.coerceIn(50, Int.MAX_VALUE.toLong()).toInt()
            val params = ssl.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            params.serverNames = listOf(SNIHostName(host))
            ssl.sslParameters = params
            ssl.startHandshake()

            val deadlineNanos = System.nanoTime() + timeoutMs * 1_000_000L
            val request = buildString {
                append("GET ").append(path).append(" HTTP/1.1\r\n")
                append("Host: ").append(host).append("\r\n")
                append("User-Agent: SiteAccelerator/0.1 (local DNS probe)\r\n")
                append("Accept: */*\r\n")
                append("Range: bytes=0-").append(policy.downloadBytes - 1).append("\r\n")
                append("Connection: close\r\n\r\n")
            }
            val requestStart = System.nanoTime()
            val output = ssl.outputStream
            output.write(request.toByteArray(Charsets.ISO_8859_1))
            output.flush()

            val input = ssl.inputStream
            val header = ByteArrayOutputStream()
            var matched = 0
            var firstByteAt = 0L
            while (header.size() < 16384) {
                if (System.nanoTime() > deadlineNanos) break
                val b = input.read()
                if (b < 0) break
                if (firstByteAt == 0L) firstByteAt = System.nanoTime()
                header.write(b)
                matched = when {
                    matched == 0 && b == '\r'.code -> 1
                    matched == 1 && b == '\n'.code -> 2
                    matched == 2 && b == '\r'.code -> 3
                    matched == 3 && b == '\n'.code -> 4
                    else -> if (b == '\r'.code) 1 else 0
                }
                if (matched == 4) break
            }
            if (matched != 4) {
                return DownloadResult(false, error = "响应头不完整")
            }

            val headerText = header.toString("ISO-8859-1")
            val statusLine = headerText.lineSequence().firstOrNull().orEmpty()
            val status = statusLine.split(' ').getOrNull(1)?.toIntOrNull()
                ?: return DownloadResult(false, error = "无效的 HTTP 响应")
            if (status != 200 && status != 206) {
                return DownloadResult(false, httpStatus = status, error = "HTTP $status")
            }

            val bodyStart = System.nanoTime()
            val ttfbMs = (bodyStart - requestStart) / 1_000_000.0
            val buffer = ByteArray(16 * 1024)
            var total = 0L
            var firstBodyAt = 0L
            while (total < policy.downloadBytes) {
                val remaining = ((deadlineNanos - System.nanoTime()) / 1_000_000L).toInt()
                if (remaining <= 0) break
                ssl.soTimeout = remaining.coerceAtLeast(1)
                val toRead = minOf(buffer.size.toLong(), (policy.downloadBytes - total)).toInt()
                val read = try {
                    input.read(buffer, 0, toRead)
                } catch (_: Exception) {
                    -1
                }
                if (read <= 0) break
                if (firstBodyAt == 0L) firstBodyAt = System.nanoTime()
                total += read
            }
            val end = System.nanoTime()
            if (total <= 0) {
                return DownloadResult(false, httpStatus = status, ttfbMs = ttfbMs, error = "未读取到响应正文")
            }
            val bodyDurationMs = if (firstBodyAt > 0L) (end - firstBodyAt) / 1_000_000.0 else 0.0
            val throughputBps = if (bodyDurationMs > 0.0) total * 1000.0 / max(bodyDurationMs, 0.5) else 0.0
            DownloadResult(
                success = true,
                bytes = total,
                durationMs = bodyDurationMs,
                throughputBps = throughputBps,
                ttfbMs = ttfbMs,
                httpStatus = status,
            )
        } catch (e: Exception) {
            DownloadResult(false, error = e.javaClass.simpleName)
        } finally {
            runCatching { ssl?.close() }
            runCatching { raw?.close() }
        }
    }

    private fun median(values: List<Double>): Double {
        if (values.isEmpty()) return 0.0
        val sorted = values.sorted()
        val mid = sorted.size / 2
        return if (sorted.size % 2 == 1) sorted[mid] else (sorted[mid - 1] + sorted[mid]) / 2.0
    }

    private companion object {
        val DEFAULT_PROBE_PATHS = listOf("/favicon.ico", "/robots.txt", "/")
    }
}
