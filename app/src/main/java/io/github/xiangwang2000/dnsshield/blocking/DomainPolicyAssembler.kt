package io.github.xiangwang2000.dnsshield.blocking

sealed class CompiledBlocklistStatus {
    data object NotConfigured : CompiledBlocklistStatus()
    data class Loaded(val entryCount: Int) : CompiledBlocklistStatus() {
        init {
            require(entryCount >= 0) { "Compiled blocklist entry count must be non-negative" }
        }
    }
    data class Rejected(val reason: String) : CompiledBlocklistStatus() {
        init {
            require(reason.isNotBlank()) { "Compiled blocklist rejection reason must not be blank" }
        }
    }
}

data class DomainPolicyAssembly(
    val matcher: DomainMatcher,
    val compiledBlocklistStatus: CompiledBlocklistStatus,
    val userRuleMatcher: UserDomainRuleMatcher = UserDomainRuleMatcher(emptyList()),
    val displayStatus: RulePolicyStatus = RulePolicyStatus()
)

/**
 * Keeps built-in protection active if the compiled list fails validation.
 * Only the validated list uses [ParentDomainMatcher]. If the resolver fails to load,
 * the list still matches exact domains. [CompositeDomainMatcher] applies user rules first.
 */
object DomainPolicyAssembler {
    fun assemble(
        compiledBlocklistProvider: (() -> CompiledBlocklist)? = null,
        userRules: Iterable<UserDomainRule> = emptyList(),
        builtInMatcher: DomainMatcher = BuiltInDomainMatcher(),
        registrableDomainResolverProvider: () -> RegistrableDomainResolver? = { null }
    ): DomainPolicyAssembly {
        val blockers = mutableListOf(builtInMatcher)
        val userRuleMatcher = UserDomainRuleMatcher(userRules)

        if (compiledBlocklistProvider == null) {
            return DomainPolicyAssembly(
                matcher = CompositeDomainMatcher(blockers, userRuleMatcher),
                compiledBlocklistStatus = CompiledBlocklistStatus.NotConfigured,
                userRuleMatcher = userRuleMatcher
            )
        }

        val compiledBlocklist = try {
            val loaded = compiledBlocklistProvider()
            loaded.validateSorted()
            loaded
        } catch (exception: Exception) {
            return DomainPolicyAssembly(
                matcher = CompositeDomainMatcher(blockers, userRuleMatcher),
                compiledBlocklistStatus = CompiledBlocklistStatus.Rejected(
                    exception.message?.takeIf(String::isNotBlank)
                        ?: exception.javaClass.simpleName
                ),
                userRuleMatcher = userRuleMatcher
            )
        }

        val exactCompiledMatcher = CompiledBlocklistMatcher(compiledBlocklist)
        val compiledMatcher = try {
            registrableDomainResolverProvider()?.let { resolver ->
                ParentDomainMatcher(exactCompiledMatcher, resolver)
            } ?: exactCompiledMatcher
        } catch (_: Exception) {
            exactCompiledMatcher
        }
        blockers += compiledMatcher

        return DomainPolicyAssembly(
            matcher = CompositeDomainMatcher(blockers, userRuleMatcher),
            compiledBlocklistStatus = CompiledBlocklistStatus.Loaded(compiledBlocklist.entryCount),
            userRuleMatcher = userRuleMatcher
        )
    }
}
