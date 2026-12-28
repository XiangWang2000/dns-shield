package io.github.xiangwang2000.dnsshield.blocking

/**
 * Compare assemblies by identity. Even an identical reload must invalidate decisions
 * made by readers that still hold the previous assembly.
 */
internal class DomainPolicyCacheKey(
    val domain: String,
    private val assembly: DomainPolicyAssembly
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DomainPolicyCacheKey) return false
        return domain == other.domain && assembly === other.assembly
    }

    override fun hashCode(): Int =
        31 * domain.hashCode() + System.identityHashCode(assembly)
}
