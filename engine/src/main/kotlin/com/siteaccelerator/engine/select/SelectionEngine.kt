package com.siteaccelerator.engine.select

import com.siteaccelerator.engine.model.ProbeResult

data class PreviousSelection(
    val selectedIp: String?,
    val switchedAt: Long,
)

data class SelectionDecision(
    val selectedIp: String?,
    val selectedScore: Int?,
    val switched: Boolean,
    val switchedAt: Long,
)

/**
 * 滞回决策：挑战者需超过当前选中得分 15% 才切换；
 * 切换后锁定 5 分钟，期间只更新测量数据、不因小幅波动换 IP。
 * 当站点声明 h3 时（[decide] 的 preferQuic=true），优先在 UDP 443 可达的候选中选择；
 * 若没有任何候选 UDP 可达，则保留基于 TCP/TLS 的优选结果。
 */
class SelectionEngine(
    private val lockMs: Long = 5 * 60_000L,
    private val switchMargin: Double = 0.15,
) {
    fun decide(
        ranked: List<ProbeResult>,
        previous: PreviousSelection?,
        nowMs: Long,
        preferQuic: Boolean = false,
    ): SelectionDecision {
        val scored = ranked
            .filter { it.gatePassed && it.score != null }
            .sortedWith(
                compareByDescending<ProbeResult> { it.score }
                    .thenBy { it.rttMedianMs ?: Double.MAX_VALUE }
                    .thenBy { it.jitterMs ?: Double.MAX_VALUE }
                    .thenBy { it.candidate.ip },
            )
        if (scored.isEmpty()) {
            return SelectionDecision(null, null, false, previous?.switchedAt ?: 0L)
        }

        val eligible = if (preferQuic) {
            scored.filter { it.quic?.reachable == true }.ifEmpty { scored }
        } else {
            scored
        }
        val best = eligible.first()

        val previousIp = previous?.selectedIp
        val previousSwitchedAt = previous?.switchedAt ?: 0L
        if (previousIp == null) {
            return SelectionDecision(best.candidate.ip, best.score, switched = true, switchedAt = nowMs)
        }

        // 当前选中项在本次测量中失效（未过门槛）或不再属于优先集合（例如声明 h3 但 UDP 不可达），立即切换
        val current = eligible.firstOrNull { it.candidate.ip == previousIp }
            ?: return SelectionDecision(best.candidate.ip, best.score, switched = true, switchedAt = nowMs)

        val locked = previousSwitchedAt > 0L && nowMs < previousSwitchedAt + lockMs
        val bestScore = best.score ?: 0
        val currentScore = current.score ?: 0
        if (!locked && best.candidate.ip != current.candidate.ip &&
            bestScore >= currentScore * (1.0 + switchMargin)
        ) {
            return SelectionDecision(best.candidate.ip, bestScore, switched = true, switchedAt = nowMs)
        }
        return SelectionDecision(current.candidate.ip, current.score, switched = false, switchedAt = previousSwitchedAt)
    }
}
