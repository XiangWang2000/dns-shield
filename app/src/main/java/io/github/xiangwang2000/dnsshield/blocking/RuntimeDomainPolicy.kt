package io.github.xiangwang2000.dnsshield.blocking

import io.github.xiangwang2000.dnsshield.R
import java.io.File

/**
 * Resolves an app-private active compiled blocklist or a caller-supplied bundled default.
 *
 * The stable path is `<filesDir>/blocklists/active.bin`. A missing file means the optional
 * blocklist selects the bundled provider when one is configured. Existing empty, malformed,
 * directory, or unreadable private inputs are passed to [DomainPolicyAssembler] as the private
 * candidate; if rejected, the bundled provider is tried when configured.
 */
object RuntimeDomainPolicy {
    const val BLOCKLIST_DIRECTORY_NAME = "blocklists"
    const val ACTIVE_BLOCKLIST_FILE_NAME = "active.bin"

    fun activeBlocklistFile(filesDirectory: File): File =
        File(File(filesDirectory, BLOCKLIST_DIRECTORY_NAME), ACTIVE_BLOCKLIST_FILE_NAME)

    fun assemble(
        filesDirectory: File,
        userRules: Iterable<UserDomainRule> = emptyList(),
        builtInMatcher: DomainMatcher = BuiltInDomainMatcher(),
        loadCompiledBlocklist: (File) -> CompiledBlocklist = CompiledBlocklistLoader::fromFile,
        loadBundledBlocklist: (() -> CompiledBlocklist)? = null,
        bundledSourceMetadata: RuleSourceMetadata? = null,
        localBlocklistDomains: Collection<String> = emptyList(),
        registrableDomainResolverProvider: () -> RegistrableDomainResolver? = { null }
    ): DomainPolicyAssembly {
        val activeFile = activeBlocklistFile(filesDirectory)
        val privateBlocklistFile = activeFile.takeIf { it.exists() }
        val builtInAndLocalMatcher = if (localBlocklistDomains.isEmpty()) {
            builtInMatcher
        } else {
            val localDomains = localBlocklistDomains.toHashSet()
            DomainMatcher { domain -> domain in localDomains || builtInMatcher.shouldBlock(domain) }
        }

        fun assembleBundled(): DomainPolicyAssembly = DomainPolicyAssembler.assemble(
            userRules = userRules,
            builtInMatcher = builtInAndLocalMatcher,
            compiledBlocklistProvider = loadBundledBlocklist,
            registrableDomainResolverProvider = registrableDomainResolverProvider
        )

        fun bundledStatus(
            assembly: DomainPolicyAssembly,
            degradationReason: RulePolicyMessage? = null
        ): RulePolicyStatus = if (assembly.compiledBlocklistStatus is CompiledBlocklistStatus.Loaded) {
            RulePolicyStatus(
                source = RuleBlocklistSource.APK_BUNDLED,
                sourceName = bundledSourceMetadata?.name.orEmpty(),
                sourceRevision = bundledSourceMetadata?.revision,
                sourceDate = bundledSourceMetadata?.sourceDate,
                entryCount = assembly.compiledBlocklistStatus.entryCount,
                validation = RuleBlocklistValidation.APK_VERIFIED,
                degradationReason = degradationReason
            )
        } else {
            RulePolicyStatus(
                degradationReason = degradationReason
                    ?: (assembly.compiledBlocklistStatus as? CompiledBlocklistStatus.Rejected)?.let {
                        RulePolicyMessage(R.string.rule_policy_raw_reason, listOf(it.reason))
                    }
            )
        }

        val privateAssembly = privateBlocklistFile?.let { file ->
            DomainPolicyAssembler.assemble(
                compiledBlocklistProvider = { loadCompiledBlocklist(file) },
                userRules = userRules,
                builtInMatcher = builtInAndLocalMatcher,
                registrableDomainResolverProvider = registrableDomainResolverProvider
            )
        }

        if (privateAssembly != null) {
            when (val status = privateAssembly.compiledBlocklistStatus) {
                is CompiledBlocklistStatus.Loaded -> return privateAssembly.copy(
                    displayStatus = RulePolicyStatus(
                        source = RuleBlocklistSource.PRIVATE_OVERRIDE,
                        entryCount = status.entryCount,
                        validation = RuleBlocklistValidation.PRIVATE_STRUCTURE_CHECKED
                    )
                )
                is CompiledBlocklistStatus.Rejected -> {
                    if (loadBundledBlocklist == null) return privateAssembly.copy(
                        displayStatus = RulePolicyStatus(
                            degradationReason = RulePolicyMessage(R.string.rule_policy_private_rejected, listOf(status.reason))
                        )
                    )

                    val bundledAssembly = assembleBundled()
                    return if (bundledAssembly.compiledBlocklistStatus is CompiledBlocklistStatus.Loaded) {
                        bundledAssembly.copy(
                            displayStatus = bundledStatus(
                                bundledAssembly,
                                RulePolicyMessage(R.string.rule_policy_private_uses_bundle, listOf(status.reason))
                            )
                        )
                    } else {
                        val bundledFailure =
                            (bundledAssembly.compiledBlocklistStatus as? CompiledBlocklistStatus.Rejected)
                                ?.reason
                        bundledAssembly.copy(
                            compiledBlocklistStatus = CompiledBlocklistStatus.Rejected(
                                "Private override rejected: ${status.reason}. Bundled fallback rejected: ${bundledFailure ?: "No APK list configured"}."
                            ),
                            displayStatus = bundledStatus(
                                bundledAssembly,
                                RulePolicyMessage(
                                    R.string.rule_policy_private_and_bundle_failed,
                                    listOf(status.reason, bundledFailure ?: RulePolicyMessage(R.string.rule_policy_no_bundle))
                                )
                            )
                        )
                    }
                }
                CompiledBlocklistStatus.NotConfigured -> Unit
            }
        }

        if (loadBundledBlocklist != null) {
            val bundledAssembly = assembleBundled()
            return bundledAssembly.copy(displayStatus = bundledStatus(bundledAssembly))
        }

        return DomainPolicyAssembler.assemble(
            userRules = userRules,
            builtInMatcher = builtInAndLocalMatcher
        )
    }
}
