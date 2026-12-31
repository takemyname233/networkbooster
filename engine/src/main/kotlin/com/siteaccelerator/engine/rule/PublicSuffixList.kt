package com.siteaccelerator.engine.rule

import java.net.IDN
import java.util.Locale

/**
 * 内置 Public Suffix List，用于把用户输入归一化为可注册域。
 * 资源缺失时退化为单标签公共后缀（仍可工作，但 co.uk 等复合后缀会被视为可注册域）。
 */
class PublicSuffixList private constructor(
    private val exact: Set<String>,
    private val wildcard: Set<String>,
    private val exceptions: Set<String>,
) {
    fun registrableDomain(host: String): String? {
        val labels = host.lowercase(Locale.ROOT).trimEnd('.').split('.')
        if (labels.isEmpty() || labels.any { it.isEmpty() }) return null
        val suffixLen = publicSuffixLength(labels)
        if (labels.size <= suffixLen) return null
        return labels.takeLast(suffixLen + 1).joinToString(".")
    }

    private fun publicSuffixLength(labels: List<String>): Int {
        val n = labels.size

        var bestException = 0
        for (i in 0 until n) {
            val candidate = labels.subList(i, n).joinToString(".")
            if (candidate in exceptions) {
                val len = n - i - 1
                if (len > bestException) bestException = len
            }
        }
        if (bestException > 0) return bestException

        var best = 0
        for (i in 0 until n) {
            val suffix = labels.subList(i, n).joinToString(".")
            if (suffix in exact) {
                best = maxOf(best, n - i)
            }
            if (i > 0 && suffix in wildcard) {
                best = maxOf(best, n - i + 1)
            }
        }
        return if (best > 0) best else 1
    }

    companion object {
        private const val RESOURCE = "/public_suffix_list.dat"

        private val instance: PublicSuffixList by lazy { load() }

        fun get(): PublicSuffixList = instance

        private fun load(): PublicSuffixList {
            val exact = HashSet<String>()
            val wildcard = HashSet<String>()
            val exceptions = HashSet<String>()
            val stream = PublicSuffixList::class.java.getResourceAsStream(RESOURCE)
                ?: return PublicSuffixList(exact, wildcard, exceptions)
            stream.bufferedReader(Charsets.UTF_8).useLines { lines ->
                for (rawLine in lines) {
                    val line = rawLine.trim()
                    if (line.isEmpty() || line.startsWith("//")) continue
                    val rule = line.substringBefore(" ").trim()
                    if (rule.isEmpty()) continue
                    when {
                        rule.startsWith("!") -> exceptions.add(ascii(rule.removePrefix("!")))
                        rule.startsWith("*.") -> wildcard.add(ascii(rule.removePrefix("*.")))
                        else -> exact.add(ascii(rule))
                    }
                }
            }
            return PublicSuffixList(exact, wildcard, exceptions)
        }

        private fun ascii(rule: String): String {
            return rule.split('.').joinToString(".") { label ->
                if (label == "*") {
                    "*"
                } else {
                    try {
                        IDN.toASCII(label, IDN.ALLOW_UNASSIGNED).lowercase(Locale.ROOT)
                    } catch (_: Exception) {
                        label.lowercase(Locale.ROOT)
                    }
                }
            }
        }
    }
}
