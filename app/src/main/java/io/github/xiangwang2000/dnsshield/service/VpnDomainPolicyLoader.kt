package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import androidx.room.withTransaction
import io.github.xiangwang2000.dnsshield.BuildConfig
import io.github.xiangwang2000.dnsshield.blocking.DomainMatcher
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyAssembly
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.blocking.ProductionBlocklistAssetLoader
import io.github.xiangwang2000.dnsshield.blocking.PublicSuffixResolverOwner
import io.github.xiangwang2000.dnsshield.blocking.PublicSuffixResolverStatus
import io.github.xiangwang2000.dnsshield.blocking.RuntimeDomainPolicy
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleValidation
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleValidator
import io.github.xiangwang2000.dnsshield.data.AppDatabase
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

// One start reads Room before and after establish(). Imports create immutable lists with
// auto-incremented IDs, so the same enabled IDs identify the same domains in both transactions.
internal class StartupLocalBlocklists {
    private var ids = emptyList<Long>()
    private var matcher = lazy { RuntimeDomainPolicy.builtInWithLocal(emptyList()) }

    suspend fun read(enabledIds: List<Long>, fetch: suspend () -> List<String>): Lazy<DomainMatcher> {
        if (enabledIds != ids) {
            val domains = if (enabledIds.isEmpty()) emptyList() else fetch()
            // Build the index after leaving Room, only once for the two startup snapshots.
            matcher = lazy { RuntimeDomainPolicy.builtInWithLocal(domains) }
            ids = enabledIds
        }
        return matcher
    }
}

/** Builds one consistent Room snapshot. The service owns serialization and publication. */
internal class VpnDomainPolicyLoader(
    private val context: Context,
    private val testHooks: DnsVpnServiceTestHooks
) {
    data class Snapshot(
        val assembly: DomainPolicyAssembly,
        val rejectedRuleCount: Int,
        val enabledLocalBlocklistIds: List<Long>
    )

    // Subdomain rules and compiled parent matching share one verified resolver per service.
    private val publicSuffixResolverOwner by lazy {
        PublicSuffixResolverOwner.fromAssets(context.assets)
    }

    // The verified production blocklist is read once per service lifecycle and retained by its
    // ByteBuffer. A private filesDir/blocklists/active.bin remains an explicit local override.
    private val productionBlocklistLoader by lazy {
        ProductionBlocklistAssetLoader.fromAssets(context.assets)
    }

    val publicSuffixStatus: PublicSuffixResolverStatus
        get() = publicSuffixResolverOwner.status()

    suspend fun load(startupLists: StartupLocalBlocklists): Snapshot = withContext(Dispatchers.IO) {
        val database = AppDatabase.getDatabase(context)
        val localBlocklists = database.localBlocklistDao()
        val (storedRules, builtInAndLocal, enabledIds) = database.withTransaction {
            val ids = localBlocklists.getEnabledListIds()
            Triple(
                database.dnsDao().getUserDomainRulesList(),
                startupLists.read(ids) { localBlocklists.getEnabledDomains() },
                ids
            )
        }
        val ruleResolver = if (storedRules.any { it.includeSubdomains }) {
            publicSuffixResolverOwner.resolverOrNull()
        } else {
            null
        }
        var rejectedRuleCount = 0
        val userRules = storedRules.mapNotNull { entity ->
            val action = runCatching { DomainRuleAction.valueOf(entity.action) }.getOrNull()
            if (action == null) {
                rejectedRuleCount++
                return@mapNotNull null
            }
            when (
                val validation = UserDomainRuleValidator.validate(
                    domain = entity.domain,
                    action = action,
                    includeSubdomains = entity.includeSubdomains,
                    resolver = ruleResolver
                )
            ) {
                is UserDomainRuleValidation.Valid -> validation.rule
                is UserDomainRuleValidation.Invalid -> {
                    rejectedRuleCount++
                    null
                }
            }
        }
        val assemblyStartedNanos = if (BuildConfig.VPN_TUNNEL_DEVICE_TEST) System.nanoTime() else 0L
        val assembly = RuntimeDomainPolicy.assemble(
            filesDirectory = context.filesDir,
            userRules = userRules,
            loadBundledBlocklist = productionBlocklistLoader::load,
            bundledSourceMetadata = productionBlocklistLoader.sourceMetadata,
            builtInMatcher = builtInAndLocal.value,
            registrableDomainResolverProvider = {
                publicSuffixResolverOwner.resolverOrNull()
            }
        )
        if (BuildConfig.VPN_TUNNEL_DEVICE_TEST) {
            testHooks.recordVpnTunnelPolicyAssemblyNanos(System.nanoTime() - assemblyStartedNanos)
        }
        Snapshot(assembly, rejectedRuleCount, enabledIds)
    }
}
