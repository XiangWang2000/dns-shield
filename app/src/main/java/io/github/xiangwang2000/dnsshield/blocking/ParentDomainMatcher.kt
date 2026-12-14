package io.github.xiangwang2000.dnsshield.blocking

/**
 * Resolves the registrable domain (effective TLD plus one) for a normalized DNS name.
 *
 * Implementations must apply both ICANN and PRIVATE Public Suffix List rules. Returning null keeps
 * matching exact-only, which is the safe fallback when the boundary is unknown.
 */
fun interface RegistrableDomainResolver {
    fun registrableDomain(domain: String): String?
}

/**
 * Extends an exact matcher to parent domains without crossing the registrable-domain boundary.
 *
 * The queried domain is checked first. When it is not an exact match, parents are checked from the
 * nearest parent through the registrable domain returned by [registrableDomainResolver]. Public
 * suffixes above that boundary are never passed to [exactMatcher].
 */
class ParentDomainMatcher(
    private val exactMatcher: DomainMatcher,
    private val registrableDomainResolver: RegistrableDomainResolver
) : DomainMatcher {
    override fun shouldBlock(domain: String): Boolean {
        val normalized = normalizeDomain(domain)
        if (!isUsableDomain(normalized)) return false

        val compiledMatcher = exactMatcher as? CompiledBlocklistMatcher
        val exactBlocked = compiledMatcher?.matchesNormalizedSuffix(normalized, 0)
            ?: exactMatcher.shouldBlock(normalized)
        if (exactBlocked) return true

        val registrableDomain = registrableDomainResolver
            .registrableDomain(normalized)
            ?.let(::normalizeDomain)
            ?.takeIf(::isRegistrableDomain)
            ?.takeIf { boundary -> isSameDomainOrSubdomain(normalized, boundary) }
            ?: return false

        val boundaryStart = normalized.length - registrableDomain.length
        var candidateStart = 0
        while (candidateStart < boundaryStart) {
            // The validated boundary guarantees another separator at or before boundaryStart - 1.
            candidateStart = normalized.indexOf('.', candidateStart) + 1
            val blocked = if (compiledMatcher != null) {
                compiledMatcher.matchesNormalizedSuffix(normalized, candidateStart)
            } else {
                exactMatcher.shouldBlock(normalized.substring(candidateStart))
            }
            if (blocked) return true
        }
        return false
    }
}

private fun normalizeDomain(domain: String): String = domain.lowercase().trim()

private fun isUsableDomain(domain: String): Boolean =
    domain.isNotEmpty() &&
        domain != "unknown" &&
        !domain.startsWith('.') &&
        !domain.endsWith('.') &&
        ".." !in domain

private fun isRegistrableDomain(domain: String): Boolean =
    isUsableDomain(domain) && '.' in domain

private fun isSameDomainOrSubdomain(domain: String, boundary: String): Boolean {
    if (domain.length < boundary.length) return false
    val boundaryStart = domain.length - boundary.length
    if (!domain.regionMatches(boundaryStart, boundary, 0, boundary.length)) return false
    return boundaryStart == 0 || domain[boundaryStart - 1] == '.'
}
