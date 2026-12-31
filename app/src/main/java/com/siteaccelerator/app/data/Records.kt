package com.siteaccelerator.app.data

import com.siteaccelerator.engine.model.AddressFamily
import com.siteaccelerator.engine.model.FallbackLevel
import com.siteaccelerator.engine.model.MatchScope
import com.siteaccelerator.engine.model.NetworkPolicyPreset
import com.siteaccelerator.engine.model.ProbeResult
import com.siteaccelerator.engine.model.QueryPath
import com.siteaccelerator.engine.model.SiteRule

data class SiteRecord(
    val id: Long,
    val input: String,
    val host: String,
    val baseDomain: String,
    val scope: MatchScope,
    val probeUrl: String?,
    val createdAt: Long,
) {
    fun toRule(): SiteRule = SiteRule(
        id = id,
        input = input,
        host = host,
        baseDomain = baseDomain,
        scope = scope,
        probeUrl = probeUrl,
        createdAt = createdAt,
    )
}

data class SelectionRecord(
    val host: String,
    val family: AddressFamily,
    val fingerprintKey: String,
    val path: QueryPath,
    val selectedIp: String?,
    val selectedScore: Int?,
    val switchedAt: Long,
    val measuredAt: Long,
    val originalIps: List<String>,
    val upstreamTtlSec: Int,
    val policyPreset: NetworkPolicyPreset?,
)

data class MeasurementRecord(
    val id: Long,
    val host: String,
    val family: AddressFamily,
    val fingerprintKey: String,
    val measuredAt: Long,
    val policyPreset: NetworkPolicyPreset?,
    val selectedIp: String?,
    val originalIps: List<String>,
    val candidates: List<ProbeResult>,
)

data class FallbackRecord(
    val id: Long,
    val host: String,
    val timestamp: Long,
    val level: FallbackLevel,
    val detail: String,
)
