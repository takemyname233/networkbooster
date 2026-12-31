package com.siteaccelerator.engine.model

import java.net.InetAddress

enum class AddressFamily(val dnsType: Int, val label: String) {
    IPV4(1, "IPv4"),
    IPV6(28, "IPv6"),
}

enum class NetworkKind { WIFI, CELLULAR, OTHER }

enum class NetworkPolicyPreset { WIFI_STANDARD, CELLULAR_STANDARD, WEAK }

enum class QueryMode { SPECIFIED_ONLY, SPECIFIED_AND_GLOBAL }

enum class QueryPath { PASS_THROUGH, SPECIFIED, GLOBAL }

enum class MatchScope { HOST_ONLY, REGISTRABLE_DOMAIN }

enum class FallbackLevel {
    PROBE_TIMEOUT,
    ALL_CANDIDATES_FAILED,
    UPSTREAM_FAILED,
    ENGINE_ERROR,
}

data class NetworkFingerprint(
    val kind: NetworkKind,
    val interfaceName: String,
    val gatewayKey: String,
    val dnsKey: String,
    val ipv6: Boolean,
) {
    val key: String
        get() = "${kind.name}|$interfaceName|$gatewayKey|$dnsKey|v6=$ipv6"
}

data class SiteRule(
    val id: Long = 0,
    val input: String,
    val host: String,
    val baseDomain: String,
    val scope: MatchScope,
    val probeUrl: String? = null,
    val createdAt: Long = 0,
) {
    fun matches(queryHost: String): Boolean {
        val h = queryHost.trimEnd('.').lowercase()
        return when (scope) {
            MatchScope.HOST_ONLY -> h == host
            MatchScope.REGISTRABLE_DOMAIN -> h == baseDomain || h.endsWith(".$baseDomain")
        }
    }
}

data class ScoreWeights(
    val rtt: Double,
    val jitter: Double,
    val tls: Double,
    val throughput: Double,
) {
    fun normalizedWithoutThroughput(): ScoreWeights {
        val sum = rtt + jitter + tls
        if (sum <= 0.0) return ScoreWeights(1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0, 0.0)
        return ScoreWeights(rtt / sum, jitter / sum, tls / sum, 0.0)
    }
}

data class ProbePolicy(
    val preset: NetworkPolicyPreset,
    val weights: ScoreWeights,
    val rttSamples: Int,
    val maxCandidates: Int,
    val maxDownloadCandidates: Int,
    val downloadBytes: Int,
    val downloadTimeoutMs: Long,
    val allowDownload: Boolean,
    val connectTimeoutMs: Long,
    val tlsTimeoutMs: Long,
    val syncBudgetMs: Long,
    val concurrency: Int,
) {
    companion object {
        fun forNetwork(
            kind: NetworkKind,
            weak: Boolean,
            cellularDownloadEnabled: Boolean,
            savingsMode: Boolean,
        ): ProbePolicy {
            val cellularDownload = cellularDownloadEnabled && !savingsMode
            return when {
                weak -> ProbePolicy(
                    preset = NetworkPolicyPreset.WEAK,
                    weights = ScoreWeights(0.40, 0.25, 0.15, 0.20),
                    rttSamples = if (kind == NetworkKind.CELLULAR && savingsMode) 1 else 2,
                    maxCandidates = 6,
                    maxDownloadCandidates = 2,
                    downloadBytes = 48 * 1024,
                    downloadTimeoutMs = 1200,
                    allowDownload = kind != NetworkKind.CELLULAR || cellularDownload,
                    connectTimeoutMs = 900,
                    tlsTimeoutMs = 1300,
                    syncBudgetMs = 800,
                    concurrency = 4,
                )

                kind == NetworkKind.CELLULAR -> ProbePolicy(
                    preset = NetworkPolicyPreset.CELLULAR_STANDARD,
                    weights = ScoreWeights(0.35, 0.20, 0.15, 0.30),
                    rttSamples = if (savingsMode) 1 else 2,
                    maxCandidates = 6,
                    maxDownloadCandidates = 2,
                    downloadBytes = 64 * 1024,
                    downloadTimeoutMs = 1200,
                    allowDownload = cellularDownload,
                    connectTimeoutMs = 900,
                    tlsTimeoutMs = 1300,
                    syncBudgetMs = 800,
                    concurrency = 4,
                )

                else -> ProbePolicy(
                    preset = NetworkPolicyPreset.WIFI_STANDARD,
                    weights = ScoreWeights(0.35, 0.15, 0.20, 0.30),
                    rttSamples = 3,
                    maxCandidates = 8,
                    maxDownloadCandidates = 2,
                    downloadBytes = 128 * 1024,
                    downloadTimeoutMs = 1500,
                    allowDownload = true,
                    connectTimeoutMs = 900,
                    tlsTimeoutMs = 1300,
                    syncBudgetMs = 800,
                    concurrency = 6,
                )
            }
        }

        fun light(policy: ProbePolicy): ProbePolicy = policy.copy(
            allowDownload = false,
            weights = policy.weights.normalizedWithoutThroughput(),
            maxCandidates = minOf(policy.maxCandidates, 6),
        )
    }
}

data class Candidate(
    val ip: String,
    val family: AddressFamily,
)

data class TcpSample(
    val success: Boolean,
    val rttMs: Double?,
    val error: String? = null,
)

data class TlsResult(
    val success: Boolean,
    val handshakeMs: Double?,
    val protocol: String? = null,
    val error: String? = null,
)

data class DownloadResult(
    val success: Boolean,
    val bytes: Long = 0,
    val durationMs: Double? = null,
    val throughputBps: Double? = null,
    val ttfbMs: Double? = null,
    val httpStatus: Int? = null,
    val error: String? = null,
)

/** UDP 443 轻量可达性探测结果（QUIC Version Negotiation 明文交互，不建立 QUIC 会话）。 */
data class QuicProbeResult(
    val reachable: Boolean,
    val rttMs: Double? = null,
    val error: String? = null,
)

/** 从 HTTPS/SVCB 记录解析出的提示：是否声明 h3、可补充的候选 IP、AliasMode 目标。 */
data class HttpsHint(
    val h3: Boolean,
    val hintIps: List<String>,
    val targetName: String? = null,
)

data class ProbeResult(
    val candidate: Candidate,
    val tcpSamples: List<TcpSample>,
    val tls: TlsResult?,
    val download: DownloadResult? = null,
    val gatePassed: Boolean,
    val gateReason: String? = null,
    val rttMedianMs: Double? = null,
    val jitterMs: Double? = null,
    val tlsMs: Double? = null,
    val throughputBps: Double? = null,
    val quic: QuicProbeResult? = null,
    val score: Int? = null,
    val rank: Int? = null,
    val selected: Boolean = false,
    val measuredAt: Long = 0,
)

data class SelectionOutcome(
    val host: String,
    val family: AddressFamily,
    val fingerprintKey: String,
    val path: QueryPath,
    val candidates: List<ProbeResult>,
    val selectedIp: String?,
    val selectedScore: Int?,
    val switchedAt: Long,
    val measuredAt: Long,
    val originalIps: List<String>,
    val upstreamTtlSec: Int,
    val policyPreset: NetworkPolicyPreset,
)

data class RuleDecision(
    val path: QueryPath,
    val rule: SiteRule? = null,
)

data class UpstreamAddressAnswer(
    val rcode: Int,
    val ips: List<String>,
    val minTtlSec: Int,
    val truncated: Boolean,
)

data class QueryContext(
    val servers: List<InetAddress>,
    val fingerprint: NetworkFingerprint,
    val ipv6Available: Boolean,
)
