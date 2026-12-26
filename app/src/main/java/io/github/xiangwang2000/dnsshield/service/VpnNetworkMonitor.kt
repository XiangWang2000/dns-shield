package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.logWarning
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.TAG
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.addLog
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.testHooks
import kotlinx.coroutines.*

internal const val NETWORK_CHANGE_DEBOUNCE_MS = 500L

/** Tracks one callback registration at a time. Stale registrations cannot release a new route. */
internal class VpnNetworkMonitor(
    private val context: Context,
    private val serviceScope: CoroutineScope,
    private val dns: VpnDnsSession,
    private val enqueueLifecycleCommand: (LifecycleCommand) -> Unit,
    private val refreshRunningNotification: () -> Unit
) {
    private val underlyingNetworkReducer = UnderlyingNetworkStateReducer()
    private val underlyingNetworkEventLock = Any()
    private val networkCallbackLock = Any()
    @Volatile private var networkCallbackToken = 0L
    @Volatile private var networkCallbackRegistration: VpnNetworkRegistration? = null
    private var networkStatusDebounceJob: Job? = null
    private val networkRecoveryTracker get() = dns.networkRecoveryTracker

    val connectivity: UnderlyingNetworkConnectivity?
        get() = if (networkCallbackRegistration != null) underlyingNetworkReducer.snapshot().connectivity else null

    fun reportIpv4Overlap(networkId: Long) {
        val registration = checkNotNull(networkCallbackRegistration)
        enqueueLifecycleCommand(
            LifecycleCommand.NetworkAddressConflict(registration.token, networkId, vpnTunnelIpv4Overlap = true)
        )
    }

    fun conflict(command: LifecycleCommand.NetworkAddressConflict): VpnAddressConflict? {
        val manager = synchronized(networkCallbackLock) {
            networkCallbackRegistration?.takeIf { it.token == command.callbackToken }?.manager
        } ?: return null
        val selectedId = selectedUnderlyingNetworkId()
        val candidateId = command.networkId ?: selectedId
        @Suppress("DEPRECATION")
        val network = when {
            candidateId == null -> manager.physicalDefaultForAddressCheck()
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P -> Network.fromNetworkHandle(candidateId)
            else -> manager.allNetworks.firstOrNull { it.networkHandle == candidateId }
        } ?: return null
        return networkAddressConflict(manager, network, selectedId, command.vpnTunnelIpv4Overlap) {
            manager.physicalDefaultForAddressCheck()?.networkHandle
        }
    }

    private fun selectedUnderlyingNetworkId(): Long? = synchronized(underlyingNetworkEventLock) {
        underlyingNetworkReducer.snapshot().selectedNetworkId
    }

    fun register(startupValidatedNetworkId: Long?): Deferred<Unit>? {
        val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (manager == null) {
            addLog(context.getString(R.string.vpn_network_monitor_failed))
            return null
        }

        val registration = synchronized(networkCallbackLock) {
            if (networkCallbackRegistration != null) return null
            val token = ++networkCallbackToken
            VpnNetworkRegistration(
                token = token,
                manager = manager,
                startupValidatedNetworkId = startupValidatedNetworkId,
                selectedUnderlyingNetworkId = ::selectedUnderlyingNetworkId,
                onConflict = { networkId ->
                    enqueueLifecycleCommand(LifecycleCommand.NetworkAddressConflict(token, networkId))
                },
                onChange = { update -> onUnderlyingNetworkChange(token, update) }
            ).also { networkCallbackRegistration = it }
        }

        val initialState = synchronized(underlyingNetworkEventLock) {
            underlyingNetworkReducer.clear()
            networkRecoveryTracker.clear()
            underlyingNetworkReducer.snapshot().also { state ->
                VpnRuntimeState.connectivity.value = state.connectivity
            }
        }
        testHooks.recordVpnTunnelNetworkSnapshot(initialState)
        scheduleNetworkStatusUpdate(
            token = registration.token,
            state = initialState,
            generation = dns.networkGeneration,
            dnsStateFenced = false
        )

        try {
            registration.register()
        } catch (exception: Exception) {
            unregister()
            logWarning(TAG, "Unable to register the underlying network callback", exception)
            addLog(context.getString(R.string.vpn_network_monitor_failed))
            return null
        }
        return registration.startupNetworkReady
    }

    private fun onUnderlyingNetworkChange(
        token: Long,
        update: (UnderlyingNetworkStateReducer) -> UnderlyingNetworkTransition?
    ) {
        val transition: UnderlyingNetworkTransition
        val generation: Long
        val dnsStateFenced: Boolean
        val startupRouteConfirmed: Boolean
        synchronized(underlyingNetworkEventLock) {
            val registration = networkCallbackRegistration ?: return
            if (
                !isCurrentUnderlyingNetworkCallback(
                    token = token,
                    currentToken = networkCallbackToken,
                    registeredToken = registration.token,
                    isVpnRunning = dns.isVpnRunning
                )
            ) return

            transition = update(underlyingNetworkReducer) ?: return
            startupRouteConfirmed = registration.startupConfirmation.confirmsFirstRoute(transition.current)
            VpnRuntimeState.connectivity.value = transition.current.connectivity
            testHooks.recordVpnTunnelNetworkSnapshot(transition.current, countChange = true)
            networkRecoveryTracker.observe(transition, System.nanoTime())
            dnsStateFenced = dns.applyNetworkChange(transition)
            generation = dns.networkGeneration
        }
        val selectedNetworkId = transition.current.selectedNetworkId
        val selectionChanged = selectedNetworkId != null && selectedNetworkId != transition.previous.selectedNetworkId
        val needsLegacyDefaultCheck = selectedNetworkId == null && Build.VERSION.SDK_INT < Build.VERSION_CODES.S
        if (selectionChanged || needsLegacyDefaultCheck) {
            // The default may already have reported its link properties while it was secondary.
            enqueueLifecycleCommand(LifecycleCommand.NetworkAddressConflict(token, selectedNetworkId))
        }
        scheduleNetworkStatusUpdate(
            token = token,
            state = transition.current,
            generation = generation,
            dnsStateFenced = dnsStateFenced,
            startupRouteConfirmed = startupRouteConfirmed,
            hasNewValidatedRoute = transition.hasNewValidatedRoute
        )
    }

    private fun scheduleNetworkStatusUpdate(
        token: Long,
        state: UnderlyingNetworkSnapshot,
        generation: Long,
        dnsStateFenced: Boolean,
        startupRouteConfirmed: Boolean = false,
        hasNewValidatedRoute: Boolean = false
    ) {
        synchronized(networkCallbackLock) {
            val registration = networkCallbackRegistration ?: return
            if (token != networkCallbackToken || registration.token != token) return
            val routeChangePending = dns.pendingChange(generation) ?: return
            if (!shouldReplaceNetworkStatusDebounce(routeChangePending, dnsStateFenced)) return
            networkStatusDebounceJob?.cancel()
            networkStatusDebounceJob = serviceScope.launch {
                // System DNS binds to the selected network Android has just validated.
                val systemRouteConfirmed = dnsStateFenced && hasNewValidatedRoute && dns.isSystemRoute(state.selectedNetworkId)
                if (!startupRouteConfirmed && !systemRouteConfirmed) delay(NETWORK_CHANGE_DEBOUNCE_MS)
                if (token != networkCallbackToken || !dns.isVpnRunning) return@launch
                if (generation != dns.networkGeneration) return@launch
                val currentState = underlyingNetworkReducer.snapshot()
                if (!dnsStateFenced && currentState != state) return@launch
                if (dnsStateFenced) {
                    // serviceScope runs on IO. Retire the old pool before releasing the route fence.
                    dns.dohClients.reset()
                }

                val latestState = synchronized(underlyingNetworkEventLock) {
                    underlyingNetworkReducer.snapshot().also { state ->
                        VpnRuntimeState.connectivity.value = state.connectivity
                    }
                }
                val recoveryMeasurement = if (
                    latestState.connectivity == UnderlyingNetworkConnectivity.ONLINE
                ) networkRecoveryTracker.takeCompletedMeasurement() else null
                val primary = dns.server.primaryIp
                addLog(context.networkStatusMessage(primary, latestState, generation, dnsStateFenced, recoveryMeasurement))
                refreshRunningNotification()
                if (dnsStateFenced) {
                    val released = dns.finishNetworkChange(generation) {
                        isCurrentUnderlyingNetworkCallback(
                            token = token,
                            currentToken = networkCallbackToken,
                            registeredToken = networkCallbackRegistration?.token,
                            isVpnRunning = dns.isVpnRunning
                        )
                    }
                    if (released) registration.startupNetworkReady?.complete(Unit)
                }
            }
        }
    }

    fun unregister() {
        val registration = synchronized(networkCallbackLock) {
            networkCallbackToken++
            networkStatusDebounceJob?.cancel()
            networkStatusDebounceJob = null
            networkCallbackRegistration.also { networkCallbackRegistration = null }
        }
        synchronized(underlyingNetworkEventLock) {
            underlyingNetworkReducer.clear()
            VpnRuntimeState.connectivity.value = UnderlyingNetworkConnectivity.UNKNOWN
            networkRecoveryTracker.clear()
        }
        dns.clearNetwork()
        registration?.unregister()
    }
}
