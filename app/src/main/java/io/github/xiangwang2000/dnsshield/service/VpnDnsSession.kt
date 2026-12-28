package io.github.xiangwang2000.dnsshield.service

import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import io.github.xiangwang2000.dnsshield.BuildConfig
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyAssembly
import io.github.xiangwang2000.dnsshield.blocking.ReloadableDomainPolicy
import io.github.xiangwang2000.dnsshield.data.DnsResolverMode
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.addLog
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.testHooks
import kotlinx.coroutines.*

/** Resolver, route, policy and tunnel identity are captured and invalidated under one lock. */
internal class VpnDnsSession(
    private val service: VpnService,
    private val serviceScope: CoroutineScope,
    private val refreshRunningNotification: () -> Unit
) {
    private val dnsStateLock = Any()
    private var resolverGeneration = 0
    private var underlyingNetworkGeneration = 0L
    private var systemDnsNetwork: Network? = null
    private var underlyingNetworkChangePending = false
    private val networkReadiness = DnsNetworkReadiness()
    val networkRecoveryTracker = UnderlyingNetworkRecoveryTracker()
    @Volatile var tunnelGeneration = 0L
        private set
    @Volatile var isVpnRunning = false
        private set
    private val domainPolicy = ReloadableDomainPolicy()
    // Both pause fields are guarded by dnsStateLock.
    private var blockingPause: DnsBlockingPause? = null
    private var blockingPauseExpiryJob: Job? = null

    val dohClients = DnsDohClients()
    private val upstreamResolver = DnsUpstreamResolver(
        plaintextFallbackFence = VpnRuntimeState.plaintextFallbackFence,
        protectUdpSocket = service::protect,
        protectTcpSocket = service::protect,
        getDohClient = dohClients::clientFor,
        isCurrentDnsState = ::isCurrentDnsState
    )
    // Replaced under dnsStateLock when either the resolver or the network generation changes.
    private var udpPrimaryBackoff = UdpPrimaryBackoff()
    val queries = VpnDnsQueryProcessor(
        context = service,
        upstreamResolver = upstreamResolver,
        dnsStateLock = dnsStateLock,
        snapshotDnsState = ::snapshotDnsState,
        isCurrentDnsStateLocked = ::isCurrentDnsStateLocked,
        awaitSystemRoute = ::awaitSystemRoute,
        awaitStableUnderlyingNetwork = ::awaitStableUnderlyingNetwork,
        networkRecoveryTracker = networkRecoveryTracker
    )

    private var upstreamDnsServer = defaultDnsServer()
    private var upstreamDohEndpoints = DohEndpointConfiguration.endpoints(upstreamDnsServer)
    private var upstreamDohCandidates = DnsTransportPolicy.eligibleEndpoints(upstreamDohEndpoints)
    private var upstreamUdpEndpoints = udpEndpoints(upstreamDnsServer, BuildConfig.DNS_UPSTREAM_PORT)

    val server get() = synchronized(dnsStateLock) { upstreamDnsServer }
    val networkGeneration get() = synchronized(dnsStateLock) { underlyingNetworkGeneration }

    fun beginSession(): Long = synchronized(dnsStateLock) { ++tunnelGeneration }

    fun invalidateSession() {
        val closeRetiredSockets = synchronized(dnsStateLock) {
            tunnelGeneration++
            upstreamResolver.retireIdleSockets()
        }
        VpnRuntimeState.closePlaintextSocketsAsync(closeRetiredSockets)
        dohClients.reset(VpnRuntimeState::closeDohPoolAsync)
    }

    fun detach() = synchronized(dnsStateLock) { VpnRuntimeState.detach(service) }

    fun updateLifecycleState(state: VpnLifecycleState) {
        synchronized(dnsStateLock) {
            VpnRuntimeState.lifecycle.value = state
            isVpnRunning = state.isRunning
            if (state != VpnLifecycleState.RUNNING) setBlockingPauseLocked(null)
        }
        VpnRuntimeState.refreshAlwaysOnVpnStatus()
    }

    fun updateResolverState(
        server: DnsServer,
        udpPort: Int = testHooks.upstreamOverride(service)?.second ?: BuildConfig.DNS_UPSTREAM_PORT
    ) {
        check(server.resolverMode != DnsResolverMode.SYSTEM || Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            service.getString(R.string.vpn_system_android_required)
        }
        val endpoints = DohEndpointConfiguration.endpoints(server)
        val candidates = DnsTransportPolicy.eligibleEndpoints(endpoints)
        val udpEndpoints = udpEndpoints(server, udpPort)
        val closeRetiredSockets = synchronized(dnsStateLock) {
            upstreamDnsServer = server
            upstreamDohEndpoints = endpoints
            upstreamDohCandidates = candidates
            upstreamUdpEndpoints = udpEndpoints
            udpPrimaryBackoff = UdpPrimaryBackoff()
            resolverGeneration++
            clearDnsStateLocked()
            upstreamResolver.resetBackoff(resolverGeneration, underlyingNetworkGeneration)
            networkReadiness.signalChange()
            upstreamResolver.retireIdleSockets()
        }
        VpnRuntimeState.closePlaintextSocketsAsync(closeRetiredSockets)
        VpnRuntimeState.transport.value = DnsTransportStatus.SETTINGS_UPDATED
    }

    fun installPolicy(assembly: DomainPolicyAssembly) = synchronized(dnsStateLock) {
        domainPolicy.install(assembly) { clearDnsStateLocked() }
        networkReadiness.signalChange()
    }

    fun clearCaches() = synchronized(dnsStateLock) { clearDnsStateLocked() }

    private fun clearDnsStateLocked() = queries.clearCaches()

    fun clearMemoryCache() {
        VpnRuntimeState.closePlaintextSocketsAsync(upstreamResolver.retireIdleSockets())
        synchronized(dnsStateLock) { clearDnsStateLocked() }
        addLog(service.getString(R.string.vpn_cache_cleared))
    }

    fun onScreenOn() {
        if (VpnRuntimeState.blockingPauseUntil.value != null) {
            synchronized(dnsStateLock) { currentDomainPolicyLocked() }
        }
    }

    fun toggleBlockingPause(): Boolean = synchronized(dnsStateLock) {
        if (!VpnRuntimeState.isCurrent(service) || VpnRuntimeState.lifecycle.value != VpnLifecycleState.RUNNING) return false
        val now = SystemClock.elapsedRealtime()
        setBlockingPauseLocked(
            if (blockingPause?.isActiveAt(now) == true) {
                null
            } else {
                DnsBlockingPause(
                    now,
                    durationMillis = testHooks.blockingPauseDurationMillis(
                        DnsBlockingPause.DEFAULT_DURATION_MILLIS
                    )
                )
            }
        )
        true
    }

    private fun setBlockingPauseLocked(pause: DnsBlockingPause?) {
        if (blockingPause === pause) return
        blockingPause = pause
        blockingPauseExpiryJob?.cancel()
        blockingPauseExpiryJob = pause?.let { session ->
            serviceScope.launch {
                var remaining = session.untilElapsedRealtimeMillis - SystemClock.elapsedRealtime()
                while (remaining > 0) {
                    delay(remaining)
                    remaining = session.untilElapsedRealtimeMillis - SystemClock.elapsedRealtime()
                }
                synchronized(dnsStateLock) {
                    if (blockingPause === session) setBlockingPauseLocked(null)
                }
            }
        }
        VpnRuntimeState.blockingPauseUntil.value = pause?.untilElapsedRealtimeMillis
        networkReadiness.signalChange()
        serviceScope.launch(Dispatchers.Main) {
            refreshRunningNotification()
        }
    }

    private fun currentDomainPolicyLocked(): DomainPolicyAssembly {
        val pause = blockingPause
        if (pause != null) {
            if (pause.isActiveAt(SystemClock.elapsedRealtime())) return pause.policy
            // A sleeping device may deliver the timer late. The next query still uses the current policy.
            setBlockingPauseLocked(null)
        }
        return domainPolicy.snapshot()
    }

    private fun snapshotDnsState(): DnsStateSnapshot = synchronized(dnsStateLock) {
        DnsStateSnapshot(
            server = upstreamDnsServer,
            dohEndpoints = upstreamDohEndpoints,
            udpEndpoints = upstreamUdpEndpoints,
            udpPrimaryBackoff = udpPrimaryBackoff,
            resolverGeneration = resolverGeneration,
            underlyingNetworkGeneration = underlyingNetworkGeneration,
            systemDnsNetwork = systemDnsNetwork,
            policyAssembly = currentDomainPolicyLocked(),
            dohCandidates = upstreamDohCandidates,
            sessionGeneration = tunnelGeneration
        )
    }

    private fun isCurrentDnsState(state: DnsStateSnapshot): Boolean = synchronized(dnsStateLock) {
        isCurrentDnsStateLocked(state)
    }

    private fun isCurrentDnsStateLocked(state: DnsStateSnapshot): Boolean {
        return state.matchesCurrentSession(
            activeServiceIsCurrent = VpnRuntimeState.isCurrent(service),
            lifecycleState = VpnRuntimeState.lifecycle.value,
            currentSessionGeneration = tunnelGeneration,
            currentResolverGeneration = resolverGeneration,
            currentUnderlyingNetworkGeneration = underlyingNetworkGeneration
        ) { currentDomainPolicyLocked() }
    }

    fun applyNetworkChange(transition: UnderlyingNetworkTransition): Boolean {
        val currentGeneration: Long
        var closeRetiredSockets: (() -> Unit)? = null
        val dnsStateFenced = synchronized(dnsStateLock) {
            val boundSystemNetworkId = systemDnsNetwork?.networkHandle?.takeIf {
                upstreamDnsServer.resolverMode == DnsResolverMode.SYSTEM
            }
            val fenced = transition.runIfDnsStateFenceRequired(boundSystemNetworkId) {
                underlyingNetworkGeneration++
                systemDnsNetwork = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    when (transition.current.connectivity) {
                        UnderlyingNetworkConnectivity.OFFLINE, UnderlyingNetworkConnectivity.UNKNOWN -> null
                        else -> transition.current.selectedNetworkId?.let { Network.fromNetworkHandle(it) }
                    }
                } else null
                udpPrimaryBackoff = UdpPrimaryBackoff()
                underlyingNetworkChangePending = true
                networkReadiness.signalChange()
                queries.clearAnswers()
                upstreamResolver.resetBackoff(resolverGeneration, underlyingNetworkGeneration)
                closeRetiredSockets = upstreamResolver.retireIdleSockets()
            }
            currentGeneration = underlyingNetworkGeneration
            fenced
        }
        if (dnsStateFenced) {
            closeRetiredSockets?.let { VpnRuntimeState.closePlaintextSocketsAsync(it) }
            queries.cancelPreviousNetwork(currentGeneration)
        }
        return dnsStateFenced
    }

    fun pendingChange(generation: Long): Boolean? = synchronized(dnsStateLock) {
        if (generation == underlyingNetworkGeneration) underlyingNetworkChangePending else null
    }

    fun isSystemRoute(networkId: Long?): Boolean = synchronized(dnsStateLock) {
        upstreamDnsServer.resolverMode == DnsResolverMode.SYSTEM && systemDnsNetwork?.networkHandle == networkId
    }

    fun finishNetworkChange(generation: Long, stillRegistered: () -> Boolean): Boolean = synchronized(dnsStateLock) {
        if (generation != underlyingNetworkGeneration || !stillRegistered()) return false
        underlyingNetworkChangePending = false
        networkReadiness.signalChange()
        true
    }

    fun clearNetwork() = synchronized(dnsStateLock) {
        systemDnsNetwork = null
        underlyingNetworkChangePending = false
        networkReadiness.signalChange()
    }

    private suspend fun awaitSystemRoute(dnsState: DnsStateSnapshot, deadline: DnsRequestDeadline): Boolean =
        networkReadiness.awaitReady(deadline) {
            synchronized(dnsStateLock) {
                when {
                    tunnelGeneration != dnsState.sessionGeneration ||
                        resolverGeneration != dnsState.resolverGeneration ||
                        currentDomainPolicyLocked() !== dnsState.policyAssembly ->
                        DnsNetworkReadiness.State.STALE
                    systemDnsNetwork == null || underlyingNetworkChangePending ->
                        DnsNetworkReadiness.State.WAITING
                    else -> DnsNetworkReadiness.State.READY
                }
            }
        }

    private suspend fun awaitStableUnderlyingNetwork(
        dnsState: DnsStateSnapshot,
        deadline: DnsRequestDeadline
    ): Boolean {
        // Ordinary queries avoid a collector, timeout job and capturing predicate.
        synchronized(dnsStateLock) {
            if (!isCurrentDnsStateLocked(dnsState)) return false
            if (!underlyingNetworkChangePending) return deadline.remainingMillis() > 0L
        }
        return networkReadiness.awaitReady(deadline) {
            synchronized(dnsStateLock) {
                when {
                    !isCurrentDnsStateLocked(dnsState) -> DnsNetworkReadiness.State.STALE
                    underlyingNetworkChangePending -> DnsNetworkReadiness.State.WAITING
                    else -> DnsNetworkReadiness.State.READY
                }
            }
        }
    }

    private fun udpEndpoints(server: DnsServer, port: Int): List<DnsUdpUpstreamEndpoint> =
        listOfNotNull(server.primaryIp, server.secondaryIp).map { address ->
            val literal = IpAddressLiteral.parse(address) ?: return emptyList()
            val ip = literal.toInetAddress()
            // Only VPN network recovery's loopback fixture listens on 15353. Its Wi-Fi recovery tests use real DNS.
            val targetPort = if (BuildConfig.BUILD_TYPE == "vpnNetworkRecoveryTest" && !ip.isLoopbackAddress) 53 else port
            DnsUdpUpstreamEndpoint(ip, targetPort)
        }
}
