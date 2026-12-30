package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyDiagnostics
import io.github.xiangwang2000.dnsshield.blocking.PublicSuffixResolverStatus
import io.github.xiangwang2000.dnsshield.blocking.RuleBlocklistSource
import io.github.xiangwang2000.dnsshield.data.AppDatabase
import io.github.xiangwang2000.dnsshield.logError
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.TAG
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.addLog
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.testHooks
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Serializes Room snapshots and publishes them to the owning DNS session on the main thread. */
internal class VpnDomainPolicyController(
    private val context: Context,
    private val dns: VpnDnsSession,
    private val lifecycleRequests: VpnLifecycleRequestTracker
) {
    private val domainPolicyReloadMutex = Mutex()
    private var appliedLocalBlocklistIds: List<Long>? = null
    private val policyLoader by lazy { VpnDomainPolicyLoader(context, testHooks) }

    suspend fun observeLocalBlocklistChanges() {
        VpnRuntimeState.lifecycle.collectLatest { state ->
            if (state != VpnLifecycleState.RUNNING) return@collectLatest
            try {
                val dao = AppDatabase.getDatabase(context).localBlocklistDao()
                dao.observeLists().conflate().collect { lists ->
                    // Each list's entries are immutable. The enabled IDs identify the local policy.
                    val enabledIds = lists.filter { it.enabled }.map { it.id }
                    if (enabledIds != appliedLocalBlocklistIds) reloadDomainPolicy()
                }
            } catch (exception: CancellationException) {
                throw exception
            } catch (exception: Exception) {
                reportDomainPolicyReloadFailure(exception)
            }
        }
    }

    suspend fun reloadDomainPolicy(
        requestGeneration: Long? = null,
        startupLists: StartupLocalBlocklists = StartupLocalBlocklists()
    ) {
        domainPolicyReloadMutex.withLock {
            reloadDomainPolicySnapshot(requestGeneration, startupLists)
        }
    }

    private suspend fun reloadDomainPolicySnapshot(
        requestGeneration: Long?,
        startupLists: StartupLocalBlocklists
    ) {
        try {
            val (assembly, rejectedRuleCount, enabledLocalBlocklistIds) = policyLoader.load(startupLists)
            if (requestGeneration != null && !lifecycleRequests.isCurrent(requestGeneration)) return
            withContext(Dispatchers.Main.immediate) {
                if (requestGeneration != null && !lifecycleRequests.isCurrent(requestGeneration)) return@withContext
                dns.installPolicy(assembly)
                appliedLocalBlocklistIds = enabledLocalBlocklistIds
                if (rejectedRuleCount > 0) {
                    addLog(context.getString(R.string.vpn_rejected_rules, rejectedRuleCount))
                }
                VpnRuntimeState.policyStatus.value = assembly.displayStatus.copy(
                    publicSuffixStatus = if (assembly.displayStatus.source == RuleBlocklistSource.BUILT_IN) {
                        PublicSuffixResolverStatus.NotLoaded
                    } else {
                        policyLoader.publicSuffixStatus
                    },
                    reloadError = null
                )
            }
            if (requestGeneration != null && !lifecycleRequests.isCurrent(requestGeneration)) return
        } catch (exception: CancellationException) {
            throw exception
        } catch (exception: Exception) {
            if (requestGeneration != null && !lifecycleRequests.isCurrent(requestGeneration)) return
            reportDomainPolicyReloadFailure(exception)
            return
        }

        addLog(DomainPolicyDiagnostics.details(VpnRuntimeState.policyStatus.value).joinToString(" · ") { it.resolve(context.resources) })
    }

    private suspend fun reportDomainPolicyReloadFailure(exception: Exception) {
        val reason = exception.message?.takeIf(String::isNotBlank)
            ?: exception.javaClass.simpleName
        logError(TAG, "Failed to reload domain policy", exception)
        withContext(Dispatchers.Main.immediate) {
            VpnRuntimeState.policyStatus.value = VpnRuntimeState.policyStatus.value.copy(reloadError = reason)
        }
        addLog(context.getString(R.string.vpn_policy_reload_failed, reason))
    }
}
