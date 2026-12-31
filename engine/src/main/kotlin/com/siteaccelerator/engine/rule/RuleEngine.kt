package com.siteaccelerator.engine.rule

import com.siteaccelerator.engine.model.QueryPath
import com.siteaccelerator.engine.model.RuleDecision
import com.siteaccelerator.engine.model.SiteRule

/**
 * 规则求值：非 A/AAAA、直通名单 → 指定站点 → 全局兜底 → 透传。
 */
class RuleEngine(
    private val rulesProvider: () -> List<SiteRule>,
    private val globalEnabled: () -> Boolean,
) {
    fun evaluate(rawHost: String, isAddressQuery: Boolean): RuleDecision {
        val host = DomainNormalizer.normalizeHost(rawHost)
            ?: return RuleDecision(QueryPath.PASS_THROUGH, null)
        if (!isAddressQuery) return RuleDecision(QueryPath.PASS_THROUGH, null)
        if (isBypass(host)) return RuleDecision(QueryPath.PASS_THROUGH, null)

        val rule = rulesProvider().firstOrNull { it.matches(host) }
        if (rule != null) return RuleDecision(QueryPath.SPECIFIED, rule)
        if (globalEnabled()) return RuleDecision(QueryPath.GLOBAL, null)
        return RuleDecision(QueryPath.PASS_THROUGH, null)
    }

    companion object {
        private val BYPASS_EXACT = setOf(
            "localhost",
            "connectivitycheck.gstatic.com",
            "connectivitycheck.android.com",
            "clients3.google.com",
            "captive.apple.com",
            "detectportal.firefox.com",
        )
        private val BYPASS_SUFFIXES = listOf(".local", ".localdomain", ".localhost", ".invalid", ".onion")

        fun isBypass(host: String): Boolean {
            val h = host.lowercase()
            if (h in BYPASS_EXACT) return true
            return BYPASS_SUFFIXES.any { h == it.removePrefix(".") || h.endsWith(it) }
        }
    }
}
