package io.github.xiangwang2000.dnsshield.service

import android.net.VpnService
import android.os.Build
import io.github.xiangwang2000.dnsshield.blocking.RulePolicyStatus
import java.lang.ref.WeakReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

/** Only state used across service instances belongs here. Never retain the Service or a query. */
internal object VpnRuntimeState {
    @Volatile private var active: WeakReference<DnsVpnService>? = null

    @Synchronized
    fun attach(service: DnsVpnService) {
        active = WeakReference(service)
    }

    @Synchronized
    fun detach(service: VpnService) {
        if (!isCurrent(service)) return
        active = null
        alwaysOn.value = null
    }

    fun isCurrent(service: VpnService): Boolean = active?.get() === service

    val activeDohClients get() = active?.get()?.dohClients

    fun toggleBlockingPause(): Boolean = active?.get()?.toggleBlockingPause() == true

    fun refreshAlwaysOnVpnStatus() {
        val service = active?.get()
        alwaysOn.value = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            service != null && lifecycle.value.isRunning
        ) service.isAlwaysOn else null
    }

    val lifecycle = MutableStateFlow(VpnLifecycleState.STOPPED)
    val addressConflict = MutableStateFlow<Int?>(null)
    val blockingPauseUntil = MutableStateFlow<Long?>(null)
    val alwaysOn = MutableStateFlow<Boolean?>(null)
    val bypassedPackages = MutableStateFlow<Set<String>>(emptySet())
    val connectivity = MutableStateFlow(UnderlyingNetworkConnectivity.UNKNOWN)
    val activeDns = MutableStateFlow("None")
    val transport = MutableStateFlow(DnsTransportStatus.IDLE)
    val policyStatus = MutableStateFlow(RulePolicyStatus.NotLoaded)

    // STRICT must still fence writes when the UI outlives a service or a new service starts.
    val plaintextFallbackFence = DnsPlaintextFallbackFence()

    val testHooks = DnsVpnServiceTestHooks(
        plaintextFallbackFence = plaintextFallbackFence,
        closePlaintextFallbackSocketsAsync = ::closePlaintextFallbackSocketsAsync,
        replaceHttpClient = { client ->
            val clients = activeDohClients
            check(client == null || clients != null) { "A test client needs a running service" }
            clients?.replace(client)
        },
        reportIpv4Overlap = { networkId -> checkNotNull(active?.get()).reportIpv4Overlap(networkId) }
    )

    private val plaintextFenceCleanupScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    fun requestPlaintextFallbackAllowed(
        resolverId: Int,
        revision: Long,
        allowed: Boolean
    ): Boolean {
        val published = plaintextFallbackFence.requestPolicy(resolverId, revision, allowed)
        if (published && !allowed) closePlaintextFallbackSocketsAsync(resolverId, revision)
        return published
    }

    fun markPlaintextFallbackPolicyPersisted(
        resolverId: Int,
        revision: Long,
        allowed: Boolean
    ): Boolean = plaintextFallbackFence.markPersisted(resolverId, revision, allowed)

    fun applyStoredPlaintextFallbackPolicy(
        resolverId: Int,
        revision: Long,
        allowed: Boolean
    ): Boolean {
        val applied = plaintextFallbackFence.applyStoredPolicy(resolverId, revision, allowed)
        if (applied && !allowed) closePlaintextFallbackSocketsAsync(resolverId, revision)
        return applied
    }

    fun closePlaintextFallbackSocketsAsync(resolverId: Int, revision: Long) {
        plaintextFenceCleanupScope.launch {
            plaintextFallbackFence.closeSocketsIfStillStrict(resolverId, revision)
        }
    }
}
