package io.github.xiangwang2000.dnsshield.blocking

import java.util.concurrent.atomic.AtomicReference

/**
 * Publishes complete assemblies atomically. Installers run one at a time so they can
 * advance the generation and clear caches while readers still see the previous matcher.
 */
class ReloadableDomainPolicy(
    initialAssembly: DomainPolicyAssembly = DomainPolicyAssembler.assemble()
) : DomainMatcher {
    private val currentAssembly = AtomicReference(initialAssembly)

    override fun shouldBlock(domain: String): Boolean =
        currentAssembly.get().matcher.shouldBlock(domain)

    override fun decisionFor(domain: String): DomainPolicyDecision =
        currentAssembly.get().matcher.decisionFor(domain)

    fun snapshot(): DomainPolicyAssembly = currentAssembly.get()

    /**
     * Installs [assembly] after [beforePublish] completes successfully.
     *
     * When [beforePublish] throws, the existing policy remains installed and the exception is
     * propagated to the caller.
     */
    fun install(
        assembly: DomainPolicyAssembly,
        beforePublish: () -> Unit = {}
    ): CompiledBlocklistStatus = synchronized(this) {
        beforePublish()
        currentAssembly.set(assembly)
        assembly.compiledBlocklistStatus
    }
}
