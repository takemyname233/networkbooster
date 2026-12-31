package com.siteaccelerator.app.engine

import com.siteaccelerator.app.core.AndroidSocketConfigurator
import com.siteaccelerator.app.core.NetworkMonitor
import com.siteaccelerator.app.core.NetworkSnapshot
import com.siteaccelerator.app.core.SettingsStore
import com.siteaccelerator.app.core.SocketProtector
import com.siteaccelerator.app.data.LocalStore
import com.siteaccelerator.app.data.SelectionRecord
import com.siteaccelerator.engine.dns.DnsCodec
import com.siteaccelerator.engine.dns.DnsQuery
import com.siteaccelerator.engine.dns.DnsUpstreamResolver
import com.siteaccelerator.engine.dns.HttpsRecordParser
import com.siteaccelerator.engine.model.AddressFamily
import com.siteaccelerator.engine.model.Candidate
import com.siteaccelerator.engine.model.FallbackLevel
import com.siteaccelerator.engine.model.HttpsHint
import com.siteaccelerator.engine.model.NetworkKind
import com.siteaccelerator.engine.model.NetworkPolicyPreset
import com.siteaccelerator.engine.model.ProbePolicy
import com.siteaccelerator.engine.model.QueryMode
import com.siteaccelerator.engine.model.QueryPath
import com.siteaccelerator.engine.model.SelectionOutcome
import com.siteaccelerator.engine.probe.CandidateProber
import com.siteaccelerator.engine.rule.DomainNormalizer
import com.siteaccelerator.engine.rule.RuleEngine
import com.siteaccelerator.engine.select.PreviousSelection
import com.siteaccelerator.engine.select.Scoring
import com.siteaccelerator.engine.select.SelectionEngine
import com.siteaccelerator.engine.util.IpFilters
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.xbill.DNS.Rcode
import java.util.concurrent.ConcurrentHashMap

data class RemeasureResult(
    val success: Boolean,
    val message: RemeasureMessage,
    val measurementHost: String? = null,
)

enum class RemeasureMessage {
    DONE,
    NO_NETWORK,
    UPSTREAM_FAILED,
    NO_CANDIDATES,
    ALL_FAILED,
}

/**
 * DNS 查询与测速优选的编排层：
 * 负责规则求值、上游解析、缓存与软过期重测、同步预算、后台探测、回退与本地记录。
 * 不直接接触 TUN，由 AccelerationVpnService 调用 [processQuery]。
 */
class QueryOrchestrator(
    private val store: LocalStore,
    private val settingsStore: SettingsStore,
    private val networkMonitor: NetworkMonitor,
    private val scope: CoroutineScope,
) {
    private val ruleEngine = RuleEngine(
        rulesProvider = { store.sites.value.map { it.toRule() } },
        globalEnabled = { settingsStore.state.value.mode == QueryMode.SPECIFIED_AND_GLOBAL },
    )
    private val selectionEngine = SelectionEngine()
    private val inFlight = HashMap<String, Deferred<SelectionOutcome>>()
    private val inFlightLock = Any()
    private val revalidatedAt = HashMap<String, Long>()
    private val lastFallbackAt = HashMap<String, Long>()
    private val lastOptimizeFailureAt = ConcurrentHashMap<String, Long>()
    private val httpsHintCache = HashMap<String, CachedHttpsHint>()
    private val httpsHintLock = Any()
    @Volatile
    private var settleUntilMs: Long = 0L

    private data class CachedHttpsHint(val hint: HttpsHint?, val fetchedAt: Long)

    init {
        scope.launch {
            networkMonitor.snapshot
                .map { it.fingerprint.key }
                .distinctUntilChanged()
                .drop(1)
                .collect {
                    // 网络切换：取消在途探测、清空失败退避，并进入 20 秒去抖稳定期
                    cancelInFlight()
                    lastOptimizeFailureAt.clear()
                    synchronized(httpsHintLock) { httpsHintCache.clear() }
                    settleUntilMs = System.currentTimeMillis() + NETWORK_SETTLE_MS
                }
        }
    }

    /**
     * 处理一条来自 TUN 的 DNS 查询报文；返回应答报文或 null（丢弃）。
     * 所有 socket 通过 protector 与底层网络绑定，确保不经过本应用的 TUN。
     * @param overTcp 查询来自 TUN 内 TCP 53 时为 true：不受 UDP 载荷上限限制，不做 TC 截断。
     */
    suspend fun processQuery(wire: ByteArray, protector: SocketProtector?, overTcp: Boolean = false): ByteArray? {
        val parsed = DnsCodec.parseQuery(wire) ?: return null
        val query = if (overTcp && parsed.maxUdpPayload < MAX_TCP_PAYLOAD) {
            parsed.copy(maxUdpPayload = MAX_TCP_PAYLOAD)
        } else {
            parsed
        }
        val snapshot = networkMonitor.snapshot.value
        if (!snapshot.available || snapshot.dnsServers.isEmpty()) {
            return if (query.isAddressQuery) DnsCodec.buildErrorResponse(query, Rcode.SERVFAIL) else null
        }
        val configurator = AndroidSocketConfigurator(snapshot.network, protector)
        val decision = ruleEngine.evaluate(query.qname, query.isAddressQuery)
        if (!query.isAddressQuery || decision.path == QueryPath.PASS_THROUGH) {
            return passThrough(query, snapshot, configurator)
        }
        val family = query.family ?: return passThrough(query, snapshot, configurator)
        if (family == AddressFamily.IPV6 && !snapshot.ipv6Available) {
            return passThrough(query, snapshot, configurator)
        }

        val now = System.currentTimeMillis()
        val resolver = DnsUpstreamResolver(configurator)
        val startedAt = System.nanoTime()
        val host = DomainNormalizer.normalizeHost(query.qname)
        val upstreamWire = resolver.resolve(snapshot.dnsServers, query.raw, UPSTREAM_TIMEOUT_MS)
        if (upstreamWire == null) {
            recordFallbackAsync(query.qname, FallbackLevel.UPSTREAM_FAILED, "上游 DNS 解析失败（${UPSTREAM_TIMEOUT_MS} ms 内无有效应答）")
            // 上游失败：优先返回本机最近一次选中的“最后已知良好” IP（低 TTL），否则返回 SERVFAIL
            val lastGood = host?.let { store.lastKnownGood(it, family) }
            if (lastGood != null) {
                return DnsCodec.buildAddressResponse(query, listOf(lastGood), family, LAST_KNOWN_GOOD_TTL_SEC)
            }
            return DnsCodec.buildErrorResponse(query, Rcode.SERVFAIL)
        }
        val answer = DnsCodec.parseAddressAnswer(upstreamWire, family)
            ?: return DnsCodec.fitResponseForClient(query, upstreamWire)
        if (answer.rcode != 0 || answer.ips.isEmpty()) {
            return DnsCodec.fitResponseForClient(query, upstreamWire)
        }
        val candidates = IpFilters.filterPublicAddresses(answer.ips, family, 8)
        if (candidates.isEmpty()) {
            return DnsCodec.fitResponseForClient(query, upstreamWire)
        }
        if (host == null) {
            return DnsCodec.fitResponseForClient(query, upstreamWire)
        }
        val probeUrl = decision.rule?.probeUrl
        val policy = buildPolicy(snapshot, decision.path == QueryPath.GLOBAL)
        val fingerprintKey = snapshot.fingerprint.key
        val cache = store.getSelection(host, family, fingerprintKey, decision.path)
        val validity = validityMs(snapshot)
        val age = if (cache != null) now - cache.measuredAt else Long.MAX_VALUE

        if (cache?.selectedIp != null && age in 0 until validity) {
            if (age >= (validity * 0.6).toLong()) {
                maybeRevalidate(
                    host, family, fingerprintKey, decision.path, snapshot, candidates, answer.ips,
                    answer.minTtlSec, probeUrl, policy, cache.selectedIp, protector,
                )
            }
            return DnsCodec.buildAddressResponse(query, listOf(cache.selectedIp), family, RESPONSE_TTL_SEC)
        }

        if (decision.path == QueryPath.GLOBAL) {
            val count = store.recordAndGet24hCount(host, now)
            if (count < GLOBAL_FREQUENCY_THRESHOLD || candidates.size < 2) {
                return DnsCodec.fitResponseForClient(query, upstreamWire)
            }
        }

        val key = jobKey(host, family, fingerprintKey, decision.path)
        // 网络切换后的去抖稳定期或上次探测全失败后的退避期内：先返回原始解析结果（短 TTL），不发起新探测
        if (now < settleUntilMs || isInFailureBackoff(key, now)) {
            return buildFallbackResponse(query, answer.ips, family, answer.minTtlSec)
        }
        if (decision.path == QueryPath.GLOBAL && !store.tryAcquireGlobalProbeSlot(host, now)) {
            return DnsCodec.fitResponseForClient(query, upstreamWire)
        }

        val preferredIp = cache?.selectedIp?.takeIf {
            now - cache.measuredAt < PREFERRED_MAX_AGE_MS
        }
        val deferred = getOrStart(key) {
            optimize(
                host = host,
                family = family,
                fingerprintKey = fingerprintKey,
                path = decision.path,
                snapshot = snapshot,
                candidates = candidates,
                originalIps = answer.ips,
                upstreamTtlSec = answer.minTtlSec,
                probeUrl = probeUrl,
                policy = policy,
                preferredIp = preferredIp,
                protector = protector,
            )
        }
        val elapsedMs = (System.nanoTime() - startedAt) / 1_000_000L
        val remaining = (policy.syncBudgetMs - elapsedMs).coerceAtLeast(0L)
        val outcome = if (remaining > 0L) {
            try {
                withTimeoutOrNull(remaining) { deferred.await() }
            } catch (_: CancellationException) {
                null
            }
        } else {
            null
        }

        val selectedIp = outcome?.selectedIp
        if (selectedIp != null) {
            return DnsCodec.buildAddressResponse(query, listOf(selectedIp), family, RESPONSE_TTL_SEC)
        }
        if (outcome != null) {
            recordFallbackAsync(host, FallbackLevel.ALL_CANDIDATES_FAILED, "全部候选 IP 未通过连通性或 TLS 门槛（候选 ${candidates.size} 个）")
            return buildFallbackResponse(query, answer.ips, family, answer.minTtlSec)
        }

        if (decision.path == QueryPath.SPECIFIED) {
            recordFallbackAsync(
                host,
                FallbackLevel.PROBE_TIMEOUT,
                "同步预算 ${policy.syncBudgetMs} ms 内未完成测速，已返回原始解析结果，后台继续测量",
            )
        }
        return buildFallbackResponse(query, answer.ips, family, answer.minTtlSec)
    }

    /**
     * 站点详情页的手动重新测速：完成一次完整探测并更新测量记录与优选缓存。
     */
    suspend fun remeasure(rawHost: String, onProgress: ((String) -> Unit)? = null): RemeasureResult {
        val host = DomainNormalizer.normalizeHost(rawHost) ?: return RemeasureResult(false, RemeasureMessage.NO_CANDIDATES)
        val snapshot = networkMonitor.snapshot.value
        if (!snapshot.available || snapshot.dnsServers.isEmpty()) {
            return RemeasureResult(false, RemeasureMessage.NO_NETWORK)
        }
        val configurator = AndroidSocketConfigurator(snapshot.network, null)
        val resolver = DnsUpstreamResolver(configurator)
        val families = buildList {
            add(AddressFamily.IPV4)
            if (snapshot.ipv6Available) add(AddressFamily.IPV6)
        }
        val rule = store.ruleForHost(host)
        val path = if (rule != null) QueryPath.SPECIFIED else QueryPath.GLOBAL
        val basePolicy = buildPolicy(snapshot, global = false)
        val policy = basePolicy.copy(syncBudgetMs = 15_000L, concurrency = 6)

        var upstreamFailed = false
        for (family in families) {
            onProgress?.invoke(family.label)
            val queryWire = DnsCodec.buildQuery(host, family.dnsType)
            val upstream = resolver.resolve(snapshot.dnsServers, queryWire, UPSTREAM_TIMEOUT_MS * 2)
            if (upstream == null) {
                upstreamFailed = true
                continue
            }
            val answer = DnsCodec.parseAddressAnswer(upstream, family) ?: continue
            if (answer.rcode != 0 || answer.ips.isEmpty()) continue
            val candidates = IpFilters.filterPublicAddresses(answer.ips, family, 8)
            if (candidates.isEmpty()) continue

            val fingerprintKey = snapshot.fingerprint.key
            val cache = store.getSelection(host, family, fingerprintKey, path)
            val preferredIp = cache?.selectedIp
            val outcome = optimize(
                host = host,
                family = family,
                fingerprintKey = fingerprintKey,
                path = path,
                snapshot = snapshot,
                candidates = candidates,
                originalIps = answer.ips,
                upstreamTtlSec = answer.minTtlSec,
                probeUrl = rule?.probeUrl,
                policy = policy,
                preferredIp = preferredIp,
                protector = null,
            )
            if (outcome.selectedIp == null) {
                recordFallbackAsync(host, FallbackLevel.ALL_CANDIDATES_FAILED, "手动测速：全部候选 IP 未通过连通性或 TLS 门槛")
                return RemeasureResult(false, RemeasureMessage.ALL_FAILED, host)
            }
            return RemeasureResult(true, RemeasureMessage.DONE, host)
        }
        val message = when {
            upstreamFailed -> RemeasureMessage.UPSTREAM_FAILED
            else -> RemeasureMessage.NO_CANDIDATES
        }
        return RemeasureResult(false, message, host)
    }

    private suspend fun optimize(
        host: String,
        family: AddressFamily,
        fingerprintKey: String,
        path: QueryPath,
        snapshot: NetworkSnapshot,
        candidates: List<String>,
        originalIps: List<String>,
        upstreamTtlSec: Int,
        probeUrl: String?,
        policy: ProbePolicy,
        preferredIp: String?,
        protector: SocketProtector?,
    ): SelectionOutcome {
        val now = System.currentTimeMillis()
        val configurator = AndroidSocketConfigurator(snapshot.network, protector)
        val prober = CandidateProber(configurator)
        // 查询 HTTPS/SVCB 记录：识别 h3 声明，并用 ipv4hint/ipv6hint 补充候选 IP
        val hint = fetchHttpsHint(host, snapshot, configurator)
        val hintIps = hint?.let { IpFilters.filterPublicAddresses(it.hintIps, family, policy.maxCandidates) }.orEmpty()
        val expandedCandidates = (candidates + hintIps).distinct().take(policy.maxCandidates)
        val h3Enabled = hint?.h3 == true
        val rawResults = prober.measure(
            host = host,
            candidates = expandedCandidates.map { Candidate(it, family) },
            policy = policy,
            probeUrl = probeUrl,
            preferredIp = preferredIp,
            nowMs = now,
            h3 = h3Enabled,
        )
        val ranked = Scoring.scoreAndRank(rawResults, policy.weights)
        val cached = store.getSelection(host, family, fingerprintKey, path)
        val previous = cached?.let { PreviousSelection(it.selectedIp, it.switchedAt) }
        val decision = selectionEngine.decide(ranked, previous, now, preferQuic = h3Enabled)
        val finalResults = ranked.map {
            it.copy(selected = decision.selectedIp != null && it.candidate.ip == decision.selectedIp)
        }
        store.saveMeasurement(
            host = host,
            family = family,
            fingerprintKey = fingerprintKey,
            measuredAt = now,
            policyPreset = policy.preset,
            selectedIp = decision.selectedIp,
            originalIps = originalIps,
            candidates = finalResults,
        )
        if (decision.selectedIp != null) {
            lastOptimizeFailureAt.remove(jobKey(host, family, fingerprintKey, path))
            store.upsertSelection(
                SelectionRecord(
                    host = host,
                    family = family,
                    fingerprintKey = fingerprintKey,
                    path = path,
                    selectedIp = decision.selectedIp,
                    selectedScore = decision.selectedScore,
                    switchedAt = decision.switchedAt,
                    measuredAt = now,
                    originalIps = originalIps,
                    upstreamTtlSec = upstreamTtlSec,
                    policyPreset = policy.preset,
                ),
            )
        } else {
            lastOptimizeFailureAt[jobKey(host, family, fingerprintKey, path)] = now
        }
        return SelectionOutcome(
            host = host,
            family = family,
            fingerprintKey = fingerprintKey,
            path = path,
            candidates = finalResults,
            selectedIp = decision.selectedIp,
            selectedScore = decision.selectedScore,
            switchedAt = decision.switchedAt,
            measuredAt = now,
            originalIps = originalIps,
            upstreamTtlSec = upstreamTtlSec,
            policyPreset = policy.preset,
        )
    }

    private suspend fun passThrough(
        query: DnsQuery,
        snapshot: NetworkSnapshot,
        configurator: AndroidSocketConfigurator,
    ): ByteArray? {
        val resolver = DnsUpstreamResolver(configurator)
        val upstream = resolver.resolve(snapshot.dnsServers, query.raw, PASS_THROUGH_TIMEOUT_MS)
            ?: return DnsCodec.buildErrorResponse(query, Rcode.SERVFAIL)
        return DnsCodec.fitResponseForClient(query, upstream)
    }

    private fun buildFallbackResponse(
        query: DnsQuery,
        originalIps: List<String>,
        family: AddressFamily,
        upstreamTtlSec: Int,
    ): ByteArray {
        val ttl = minOf(FALLBACK_TTL_SEC, upstreamTtlSec.coerceAtLeast(1))
        return DnsCodec.buildAddressResponse(query, originalIps, family, ttl)
    }

    private fun buildPolicy(snapshot: NetworkSnapshot, global: Boolean): ProbePolicy {
        val settings = settingsStore.state.value
        val base = ProbePolicy.forNetwork(
            kind = snapshot.kind,
            weak = snapshot.weak,
            cellularDownloadEnabled = settings.cellularDownloadEnabled,
            savingsMode = settings.savingsMode,
        )
        return if (global) ProbePolicy.light(base) else base
    }

    private fun validityMs(snapshot: NetworkSnapshot): Long {
        return when {
            snapshot.weak -> 5 * 60_000L
            snapshot.kind == NetworkKind.WIFI -> 10 * 60_000L
            snapshot.kind == NetworkKind.CELLULAR -> 15 * 60_000L
            else -> 10 * 60_000L
        }
    }

    private fun maybeRevalidate(
        host: String,
        family: AddressFamily,
        fingerprintKey: String,
        path: QueryPath,
        snapshot: NetworkSnapshot,
        candidates: List<String>,
        originalIps: List<String>,
        upstreamTtlSec: Int,
        probeUrl: String?,
        policy: ProbePolicy,
        preferredIp: String?,
        protector: SocketProtector?,
    ) {
        val now = System.currentTimeMillis()
        if (now < settleUntilMs) return
        val key = jobKey(host, family, fingerprintKey, path)
        synchronized(inFlightLock) {
            if (inFlight[key]?.isActive == true) return
            val last = revalidatedAt[key] ?: 0L
            if (now - last < MIN_REVALIDATE_INTERVAL_MS) return
            revalidatedAt[key] = now
        }
        getOrStart(key) {
            optimize(
                host = host,
                family = family,
                fingerprintKey = fingerprintKey,
                path = path,
                snapshot = snapshot,
                candidates = candidates,
                originalIps = originalIps,
                upstreamTtlSec = upstreamTtlSec,
                probeUrl = probeUrl,
                policy = policy,
                preferredIp = preferredIp,
                protector = protector,
            )
        }
    }

    private fun getOrStart(key: String, block: suspend () -> SelectionOutcome): Deferred<SelectionOutcome> {
        synchronized(inFlightLock) {
            val existing = inFlight[key]
            if (existing != null && existing.isActive) return existing
            val deferred = scope.async { block() }
            inFlight[key] = deferred
            deferred.invokeOnCompletion {
                synchronized(inFlightLock) {
                    if (inFlight[key] === deferred) inFlight.remove(key)
                }
            }
            return deferred
        }
    }

    private fun cancelInFlight() {
        synchronized(inFlightLock) {
            inFlight.values.forEach { it.cancel() }
            inFlight.clear()
            revalidatedAt.clear()
        }
    }

    private fun isInFailureBackoff(key: String, now: Long): Boolean {
        val last = lastOptimizeFailureAt[key] ?: return false
        return now - last in 0 until FAILURE_BACKOFF_MS
    }

    /**
     * 查询 HTTPS/SVCB 记录并缓存 10 分钟；解析失败或无记录时缓存空结果，避免重复查询。
     */
    private fun fetchHttpsHint(
        host: String,
        snapshot: NetworkSnapshot,
        configurator: AndroidSocketConfigurator,
    ): HttpsHint? {
        val now = System.currentTimeMillis()
        synchronized(httpsHintLock) {
            httpsHintCache[host]?.let { cached ->
                if (now - cached.fetchedAt in 0 until HTTPS_HINT_TTL_MS) return cached.hint
            }
        }
        val hint = queryHttpsHint(host, snapshot, configurator, depth = 0)
        synchronized(httpsHintLock) {
            if (httpsHintCache.size > 256) {
                httpsHintCache.entries.removeIf { now - it.value.fetchedAt > HTTPS_HINT_TTL_MS * 2 }
            }
            httpsHintCache[host] = CachedHttpsHint(hint, now)
        }
        return hint
    }

    private fun queryHttpsHint(
        host: String,
        snapshot: NetworkSnapshot,
        configurator: AndroidSocketConfigurator,
        depth: Int,
    ): HttpsHint? {
        return try {
            val resolver = DnsUpstreamResolver(configurator)
            val queryWire = DnsCodec.buildQuery(host, TYPE_HTTPS)
            val response = resolver.resolve(snapshot.dnsServers, queryWire, HTTPS_QUERY_TIMEOUT_MS) ?: return null
            val hint = HttpsRecordParser.parseHint(response) ?: return null
            // AliasMode：未取得服务参数时，对别名目标再查询一次
            val aliasTarget = hint.targetName
            if (!hint.h3 && hint.hintIps.isEmpty() && aliasTarget != null && depth == 0) {
                val target = DomainNormalizer.normalizeHost(aliasTarget)
                if (target != null && target != host) {
                    val aliasHint = queryHttpsHint(target, snapshot, configurator, depth + 1)
                    if (aliasHint != null) {
                        return HttpsHint(
                            h3 = aliasHint.h3,
                            hintIps = (hint.hintIps + aliasHint.hintIps).distinct(),
                            targetName = null,
                        )
                    }
                }
            }
            hint
        } catch (_: Exception) {
            null
        }
    }

    /**
     * 优选引擎发生未预期异常时记录到本地回退记录（由服务层在停止接管前调用）。
     */
    fun recordEngineError(host: String?, detail: String) {
        scope.launch {
            runCatching { store.recordFallback(host ?: "-", FallbackLevel.ENGINE_ERROR, detail) }
        }
    }

    private fun recordFallbackAsync(host: String, level: FallbackLevel, detail: String) {
        val now = System.currentTimeMillis()
        synchronized(lastFallbackAt) {
            val key = "$host|${level.name}"
            val last = lastFallbackAt[key] ?: 0L
            if (now - last < FALLBACK_RECORD_INTERVAL_MS) return
            lastFallbackAt[key] = now
            if (lastFallbackAt.size > 500) {
                lastFallbackAt.entries.removeIf { now - it.value > FALLBACK_RECORD_INTERVAL_MS * 10 }
            }
        }
        scope.launch {
            runCatching { store.recordFallback(host, level, detail) }
        }
    }

    private fun jobKey(host: String, family: AddressFamily, fingerprintKey: String, path: QueryPath): String =
        "$host|${family.name}|$fingerprintKey|${path.name}"

    private companion object {
        const val UPSTREAM_TIMEOUT_MS = 700L
        const val PASS_THROUGH_TIMEOUT_MS = 1500L
        const val RESPONSE_TTL_SEC = 60
        const val FALLBACK_TTL_SEC = 30
        const val LAST_KNOWN_GOOD_TTL_SEC = 30
        const val GLOBAL_FREQUENCY_THRESHOLD = 2
        const val MIN_REVALIDATE_INTERVAL_MS = 3 * 60_000L
        const val PREFERRED_MAX_AGE_MS = 60 * 60_000L
        const val FALLBACK_RECORD_INTERVAL_MS = 60_000L
        const val NETWORK_SETTLE_MS = 20_000L
        const val FAILURE_BACKOFF_MS = 60_000L
        const val HTTPS_HINT_TTL_MS = 10 * 60_000L
        const val HTTPS_QUERY_TIMEOUT_MS = 600L
        const val TYPE_HTTPS = 65
        const val MAX_TCP_PAYLOAD = 65535
    }
}
