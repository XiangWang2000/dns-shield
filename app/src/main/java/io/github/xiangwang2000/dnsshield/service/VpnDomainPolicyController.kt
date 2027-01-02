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
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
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
    private val observationState = LocalBlocklistObservationState()
    private var reloadOnNextObservation = false
    private val policyLoader by lazy { VpnDomainPolicyLoader(context, testHooks) }

    suspend fun observeLocalBlocklistChanges() {
        combine(VpnRuntimeState.lifecycle, observationState.restartGeneration) { state, _ -> state }.collectLatest { state ->
            if (state != VpnLifecycleState.RUNNING) return@collectLatest
            observationState.markStarted()
            try {
                flow {
                    val dao = AppDatabase.getDatabase(context).localBlocklistDao()
                    emitAll(dao.observeLists())
                }.flowOn(Dispatchers.IO).conflate().retryLocalBlocklistObservation().collect { lists ->
                    // Each list's entries are immutable. The enabled IDs identify the local policy.
                    val enabledIds = lists.filter { it.enabled }.map { it.id }
                    val forced = reloadOnNextObservation
                    reloadOnNextObservation = false
                    if (forced || enabledIds != appliedLocalBlocklistIds) reloadDomainPolicy()
                }
                observationState.markStopped()
            } catch (exception: CancellationException) {
                throw exception
            } catch (exception: Exception) {
                observationState.markStopped()
                reportDomainPolicyReloadFailure(exception)
            }
        }
    }

    /** Re-read the policy and resume observation after its bounded retries were exhausted. */
    suspend fun reloadAndResumeObservation() {
        val reloaded = reloadDomainPolicy()
        observationState.resumeIfStopped { reloadOnNextObservation = !reloaded }
    }

    suspend fun reloadDomainPolicy(
        requestGeneration: Long? = null
    ): Boolean {
        return domainPolicyReloadMutex.withLock {
            reloadDomainPolicySnapshot(requestGeneration)
        }
    }

    private suspend fun reloadDomainPolicySnapshot(requestGeneration: Long?): Boolean {
        try {
            val (assembly, rejectedRuleCount, enabledLocalBlocklistIds) = policyLoader.load()
            if (requestGeneration != null && !lifecycleRequests.isCurrent(requestGeneration)) return false
            val installed = withContext(Dispatchers.Main.immediate) {
                if (requestGeneration != null && !lifecycleRequests.isCurrent(requestGeneration)) return@withContext false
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
                true
            }
            if (!installed || requestGeneration != null && !lifecycleRequests.isCurrent(requestGeneration)) return false
        } catch (exception: CancellationException) {
            throw exception
        } catch (exception: Exception) {
            if (requestGeneration != null && !lifecycleRequests.isCurrent(requestGeneration)) return false
            reportDomainPolicyReloadFailure(exception)
            return false
        }

        addLog(DomainPolicyDiagnostics.details(VpnRuntimeState.policyStatus.value).joinToString(" · ") { it.resolve(context.resources) })
        return true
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
