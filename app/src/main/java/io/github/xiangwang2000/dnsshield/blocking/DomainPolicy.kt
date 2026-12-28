package io.github.xiangwang2000.dnsshield.blocking

/**
 * The most specific user rule wins. At the same domain, an exact rule takes precedence
 * over one that includes subdomains. If no rule matches, the first blocker to match wins.
 * The blocker list is copied at construction.
 */
class CompositeDomainMatcher(
    blockers: Iterable<DomainMatcher>,
    private val userRules: UserDomainRuleMatcher = UserDomainRuleMatcher(emptyList())
) : DomainMatcher {
    private val blockers = blockers.toList()

    override fun shouldBlock(domain: String): Boolean = decisionFor(domain).blocked

    override fun decisionFor(domain: String): DomainPolicyDecision {
        val normalized = normalizeDomain(domain)
        if (!isUsableDomain(normalized)) return DomainPolicyDecision.DEFAULT_ALLOW
        return when (userRules.decisionFor(normalized)) {
            DomainRuleAction.ALLOW -> DomainPolicyDecision.USER_ALLOW
            DomainRuleAction.BLOCK -> DomainPolicyDecision.USER_BLOCK
            null -> if (blockers.any { it.shouldBlock(normalized) }) {
                DomainPolicyDecision.LIST_BLOCK
            } else {
                DomainPolicyDecision.DEFAULT_ALLOW
            }
        }
    }
}

private fun normalizeDomain(domain: String): String = domain.lowercase().trim()

private fun isUsableDomain(domain: String): Boolean =
    domain.isNotEmpty() && domain != "unknown"
