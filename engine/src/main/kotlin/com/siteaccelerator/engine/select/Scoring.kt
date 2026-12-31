package com.siteaccelerator.engine.select

import com.siteaccelerator.engine.model.ProbeResult
import com.siteaccelerator.engine.model.ScoreWeights
import kotlin.math.roundToInt

/**
 * 候选集内归一化评分：
 * score = 100 × (1 − Σ wᵢ × normᵢ)，延迟/抖动/TLS 越小越好，吞吐越大越好。
 * 仅对完成阶段二下载测速的候选使用完整权重；若下载全部不可用，
 * 则去掉吞吐权重并对剩余权重重新归一化，不把“未测量”当作 0。
 */
object Scoring {
    fun scoreAndRank(results: List<ProbeResult>, weights: ScoreWeights): List<ProbeResult> {
        val passing = results.filter { it.gatePassed && it.rttMedianMs != null }
        if (passing.isEmpty()) return results

        val attempted = passing.filter { it.download != null }
        val hasSuccessfulDownload = attempted.any { (it.throughputBps ?: 0.0) > 0.0 }
        val useDownloadWeights = weights.throughput > 0.0 && hasSuccessfulDownload
        val scoreSet = if (useDownloadWeights) attempted else passing
        val effective = if (useDownloadWeights) weights else weights.normalizedWithoutThroughput()

        val rttValues = scoreSet.mapNotNull { it.rttMedianMs }
        val jitterValues = scoreSet.map { it.jitterMs ?: 0.0 }
        val tlsValues = scoreSet.mapNotNull { it.tlsMs }
        val throughputValues = if (useDownloadWeights) scoreSet.map { it.throughputBps ?: 0.0 } else emptyList()

        val scoreByIp = HashMap<String, Int>()
        for (probe in scoreSet) {
            var penalty = 0.0
            penalty += effective.rtt * normalize(probe.rttMedianMs ?: 0.0, rttValues, higherIsBetter = false)
            penalty += effective.jitter * normalize(probe.jitterMs ?: 0.0, jitterValues, higherIsBetter = false)
            penalty += effective.tls * normalize(probe.tlsMs ?: 0.0, tlsValues, higherIsBetter = false)
            if (effective.throughput > 0.0) {
                penalty += effective.throughput *
                    normalize(probe.throughputBps ?: 0.0, throughputValues, higherIsBetter = true)
            }
            scoreByIp[probe.candidate.ip] = (100.0 * (1.0 - penalty)).coerceIn(0.0, 100.0).roundToInt()
        }

        val scored = scoreSet
            .sortedWith(
                compareByDescending<ProbeResult> { scoreByIp[it.candidate.ip] ?: -1 }
                    .thenBy { it.rttMedianMs ?: Double.MAX_VALUE }
                    .thenBy { it.jitterMs ?: Double.MAX_VALUE }
                    .thenBy { it.candidate.ip },
            )
            .mapIndexed { index, probe ->
                probe.copy(score = scoreByIp[probe.candidate.ip], rank = index + 1)
            }
        val unscored = results.filter { result -> scored.none { it.candidate.ip == result.candidate.ip } }
            .map { it.copy(score = null, rank = null) }
        return scored + unscored
    }

    private fun normalize(value: Double, all: List<Double>, higherIsBetter: Boolean): Double {
        if (all.isEmpty()) return 0.0
        val min = all.minOrNull() ?: return 0.0
        val max = all.maxOrNull() ?: return 0.0
        if (max - min <= 1e-9) return 0.0
        val ratio = ((value - min) / (max - min)).coerceIn(0.0, 1.0)
        return if (higherIsBetter) 1.0 - ratio else ratio
    }
}
