package io.github.xiangwang2000.dnsshield.blocking

import android.icu.text.IDNA
import java.util.Locale

enum class DomainRuleAction {
    ALLOW,
    BLOCK
}

data class UserDomainRule(
    val domain: String,
    val action: DomainRuleAction,
    val includeSubdomains: Boolean
)

object DomainNameNormalizer {
    private val strictIdna by lazy(LazyThreadSafetyMode.PUBLICATION) {
        IDNA.getUTS46Instance(IDNA.NONTRANSITIONAL_TO_ASCII or IDNA.USE_STD3_RULES)
    }
    private val queryIdna by lazy(LazyThreadSafetyMode.PUBLICATION) {
        IDNA.getUTS46Instance(IDNA.NONTRANSITIONAL_TO_ASCII)
    }

    /** Returns a canonical ASCII DNS name, or null when [input] is not a valid domain name. */
    fun normalize(input: String): String? = normalize(input, allowUnderscores = false)

    // DNS service labels can contain underscores. Stored rule names remain strict hostnames.
    internal fun normalizeQuery(input: String): String? {
        // Wire names are already lowercase ASCII. Validate without IDN conversion or label copies.
        if (isCanonicalAscii(input, allowUnderscores = true)) return input
        return normalize(input, allowUnderscores = '_' in input)
    }

    private fun normalize(input: String, allowUnderscores: Boolean): String? {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) return null

        val asciiInput = trimmed.all { it.code < 0x80 }
        val plainAscii = trimmed.removeSuffix(".").lowercase(Locale.ROOT)
        if (asciiInput) {
            if (!isCanonicalAscii(plainAscii, allowUnderscores)) return null
            if (plainAscii.split('.').none { it.startsWith("xn--") }) return plainAscii
        }

        val output = StringBuilder(trimmed.length)
        val info = IDNA.Info()
        try {
            (if (allowUnderscores) queryIdna else strictIdna).nameToASCII(trimmed, output, info)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (info.hasErrors()) return null

        val ascii = output.toString().removeSuffix(".").lowercase(Locale.ROOT)
        return ascii.takeIf { isCanonicalAscii(it, allowUnderscores) }
    }

    private fun isCanonicalAscii(name: String, allowUnderscores: Boolean): Boolean {
        if (name.length !in 1..MAX_DOMAIN_LENGTH) return false
        var labelLength = 0
        for (i in name.indices) {
            when (name[i]) {
                '.' -> {
                    if (labelLength == 0 || name[i - 1] == '-') return false
                    labelLength = 0
                    continue
                }
                in 'a'..'z', in '0'..'9' -> Unit
                '-' -> if (labelLength == 0) return false
                '_' -> if (!allowUnderscores) return false
                else -> return false
            }
            if (++labelLength > MAX_LABEL_LENGTH) return false
        }
        return labelLength > 0 && name.last() != '-'
    }

    private const val MAX_LABEL_LENGTH = 63
    private const val MAX_DOMAIN_LENGTH = 253
}

/** An immutable snapshot of user rules, resolved by the most-specific matching domain. */
class UserDomainRuleMatcher(rules: Iterable<UserDomainRule>) {
    private val apex: Map<String, DomainRuleAction>
    private val parents: Array<Map.Entry<String, DomainRuleAction>>
    private val parentHashes: IntArray

    init {
        val exact = HashMap<String, DomainRuleAction>()
        val subtrees = HashMap<String, DomainRuleAction>()
        for (rule in rules) {
            val domain = DomainNameNormalizer.normalize(rule.domain) ?: continue
            if (rule.includeSubdomains) subtrees[domain] = rule.action else exact[domain] = rule.action
        }
        // An exact rule takes precedence only at the apex.
        apex = subtrees + exact
        parents = subtrees.entries.sortedBy { it.key.hashCode() }.toTypedArray()
        parentHashes = IntArray(parents.size) { parents[it].key.hashCode() }
    }

    fun decisionFor(domain: String): DomainRuleAction? {
        if (apex.isEmpty()) return null
        val normalized = DomainNameNormalizer.normalizeQuery(domain) ?: return null
        apex[normalized]?.let { return it }
        if (parents.isEmpty()) return null

        // Build String.hashCode for each suffix in one backwards scan, without copying substrings.
        // Later matches are more specific. Always verify the full suffix, including on collisions.
        var hash = 0
        var power = 1
        var action: DomainRuleAction? = null
        for (i in normalized.lastIndex downTo 0) {
            val c = normalized[i]
            if (c == '.') {
                parentAction(normalized, i + 1, hash)?.let { action = it }
            }
            hash += c.code * power
            power *= 31
        }
        return action
    }

    private fun parentAction(domain: String, start: Int, hash: Int): DomainRuleAction? {
        var index = parentHashes.binarySearch(hash)
        if (index < 0) return null
        while (index > 0 && parentHashes[index - 1] == hash) index--
        while (index < parents.size && parentHashes[index] == hash) {
            val rule = parents[index]
            if (rule.key.length == domain.length - start && domain.endsWith(rule.key)) return rule.value
            index++
        }
        return null
    }
}
