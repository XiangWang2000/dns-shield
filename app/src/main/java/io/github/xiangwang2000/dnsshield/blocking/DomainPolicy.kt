package io.github.xiangwang2000.dnsshield.blocking

/**
 * Applies Room-backed user-domain rules before blocking matchers.
 *
 * The matcher list is snapshotted at construction time. Blocking short-circuits on the first
 * positive result. A matching user rule overrides the protection lists; within the user rules, the
 * most-specific matching domain wins and an exact rule wins over a same-domain subdomain rule at
 * the apex.
 */
class CompositeDomainMatcher(
    blockers: Iterable<DomainMatcher>,
    private val userRules: UserDomainRuleMatcher = UserDomainRuleMatcher(emptyList())
) : DomainMatcher {
    private val blockers = blockers.toList()

    override fun shouldBlock(domain: String): Boolean {
        val normalized = normalizeDomain(domain)
        if (!isUsableDomain(normalized)) return false
        when (userRules.decisionFor(normalized)) {
            DomainRuleAction.ALLOW -> return false
            DomainRuleAction.BLOCK -> return true
            null -> Unit
        }
        return blockers.any { it.shouldBlock(normalized) }
    }
}

private fun normalizeDomain(domain: String): String = domain.lowercase().trim()

private fun isUsableDomain(domain: String): Boolean =
    domain.isNotEmpty() && domain != "unknown"
