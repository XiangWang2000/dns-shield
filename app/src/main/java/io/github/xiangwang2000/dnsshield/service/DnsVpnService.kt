package io.github.xiangwang2000.dnsshield.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.res.Configuration
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.content.ContextCompat
import io.github.xiangwang2000.dnsshield.BuildConfig
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.blocking.RulePolicyStatus
import io.github.xiangwang2000.dnsshield.logError
import io.github.xiangwang2000.dnsshield.logWarning
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.asStateFlow
import okhttp3.OkHttpClient

class DnsVpnService : VpnService() {

    companion object {
        const val TAG = "DnsVpnService"
        const val ACTION_START = "io.github.xiangwang2000.dnsshield.service.START"
        const val ACTION_STOP = "io.github.xiangwang2000.dnsshield.service.STOP"
        const val ACTION_RESTART = "io.github.xiangwang2000.dnsshield.service.RESTART"
        const val ACTION_UPDATE_DNS = "io.github.xiangwang2000.dnsshield.service.UPDATE_DNS"
        const val EXTRA_RESOLVER_COMMAND_REVISION = "resolverCommandRevision"
        const val ACTION_RELOAD_DOMAIN_POLICY = "io.github.xiangwang2000.dnsshield.service.RELOAD_DOMAIN_POLICY"

        private const val MEMORY_TRIM_CLEAR_CACHE_LEVEL = 60

        const val VPN_IP = DnsVpnAddresses.IPV4_CLIENT
        const val DUMMY_DNS_IP = DnsVpnAddresses.IPV4_DNS

        val lifecycleStateFlow = VpnRuntimeState.lifecycle.asStateFlow()
        val protectionErrorMessageResourceFlow = VpnRuntimeState.protectionError.asStateFlow()
        internal val blockingPauseUntilElapsedRealtimeFlow = VpnRuntimeState.blockingPauseUntil.asStateFlow()
        internal val alwaysOnVpnEnabledFlow = VpnRuntimeState.alwaysOn.asStateFlow()
        val appliedBypassedAppPackageNamesFlow = VpnRuntimeState.bypassedPackages.asStateFlow()
        val underlyingNetworkConnectivityFlow = VpnRuntimeState.connectivity.asStateFlow()
        internal val diagnosticsFlow = DnsLogRuntime.diagnosticsFlow.asStateFlow()
        val activeDnsFlow = VpnRuntimeState.activeDns.asStateFlow()
        val dnsTransportStatusFlow = VpnRuntimeState.transport.asStateFlow()
        val liveLogsFlow = DnsLogRuntime.liveLogsFlow.asStateFlow()
        val liveDecisionEventsFlow = DnsLogRuntime.liveDecisionEventsFlow.asStateFlow()
        val rulePolicyStatusFlow = VpnRuntimeState.policyStatus.asStateFlow()
        internal val testHooks get() = DnsVpnServiceTestHooks

        internal fun requestToggleBlockingPause() = VpnRuntimeState.toggleBlockingPause()

        internal fun refreshAlwaysOnVpnStatus() = VpnRuntimeState.refreshAlwaysOnVpnStatus()

        fun requestPlaintextFallbackAllowed(resolverId: Int, revision: Long, allowed: Boolean) =
            VpnRuntimeState.requestPlaintextFallbackAllowed(resolverId, revision, allowed)

        fun markPlaintextFallbackPolicyPersisted(resolverId: Int, revision: Long, allowed: Boolean) =
            VpnRuntimeState.markPlaintextFallbackPolicyPersisted(resolverId, revision, allowed)

        fun applyStoredPlaintextFallbackPolicy(resolverId: Int, revision: Long, allowed: Boolean) =
            VpnRuntimeState.applyStoredPlaintextFallbackPolicy(resolverId, revision, allowed)

        internal fun getOkHttpClient(): OkHttpClient =
            (VpnRuntimeState.activeDohClients ?: DnsDohClients()).base()

        fun setUiForeground(isForeground: Boolean) = DnsLogRuntime.setUiForeground(isForeground)

        fun addLog(message: String) = DnsLogRuntime.addLog(message)

        fun clearLogs() = DnsLogRuntime.clearLogs()
    }

    private val serviceJob = SupervisorJob()
    private val serviceScope = CoroutineScope(serviceJob + Dispatchers.IO)
    private val commands = VpnLifecycleDispatcher(this, serviceScope, ::prepareVpnStart)
    private val notifications: VpnForegroundNotifications = VpnForegroundNotifications(this) { networks.connectivity }
    private val dns = VpnDnsSession(this, serviceScope, notifications::refresh)
    private val policy = VpnDomainPolicyController(this, dns, commands.lifecycleRequests)
    private val resolvers = VpnResolverSettings(this, dns)
    private val networks: VpnNetworkMonitor = VpnNetworkMonitor(this, serviceScope, dns, commands::enqueue, notifications::refresh)
    private var tunnel: VpnTunnelSession? = null

    private val pauseWakeReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = dns.onScreenOn()
    }

    internal val dohClients get() = dns.dohClients

    internal fun toggleBlockingPause() = dns.toggleBlockingPause()

    internal fun reportIpv4Overlap(networkId: Long) = networks.reportIpv4Overlap(networkId)

    override fun onCreate() {
        super.onCreate()
        VpnRuntimeState.attach(this)
        ContextCompat.registerReceiver(
            this,
            pauseWakeReceiver,
            IntentFilter(Intent.ACTION_SCREEN_ON),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        createVpnNotificationChannel(this)
        serviceScope.launch(Dispatchers.Main.immediate) { policy.observeLocalBlocklistChanges() }
        commands.start(::handleCommand)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int =
        commands.onStartCommand(intent, startId)

    override fun onRevoke() = commands.onRevoke()

    override fun onDestroy() {
        unregisterReceiver(pauseWakeReceiver)
        dns.detach()
        commands.close()
        closeTunnelResources()
        serviceJob.cancel()
        super.onDestroy()
    }

    private suspend fun handleCommand(command: LifecycleCommand) {
        when (command) {
            is LifecycleCommand.Start -> {
                val persisted = command.intentWrite?.let { commands.persistExplicitStart(it) } ?: true
                if (persisted && commands.isCurrentStartRequest(command.requestGeneration)) {
                    startVpn(command.requestGeneration)
                }
                if (lifecycleStateFlow.value.canStart) commands.stopSelfIfIdle(command.startId)
            }
            is LifecycleCommand.Stop -> {
                commands.persistUserIntent(
                    command.intentWrite,
                    action = if (command.revoked) "revoke" else "stop",
                    consequence = "VPN shutdown will continue"
                )
                stopVpn()
                commands.stopSelfIfIdle(command.startId)
            }
            is LifecycleCommand.Restart -> {
                restartTunnel(command.requestGeneration)
                if (lifecycleStateFlow.value.canStart) commands.stopSelfIfIdle(command.startId)
            }
            is LifecycleCommand.UpdateDns -> {
                resolvers.applyUpdate(command)
                commands.stopSelfIfIdle(command.startId)
            }
            is LifecycleCommand.ReloadDomainPolicy -> {
                // A rule saved while running can arrive after STOP with a newer startId.
                if (dns.isVpnRunning) policy.reloadAndResumeObservation()
                commands.stopSelfIfIdle(command.startId)
            }
            is LifecycleCommand.TunnelEnded -> handleTunnelEnded(command)
            is LifecycleCommand.NetworkAddressConflict ->
                networks.conflict(command)?.let { stopForAddressConflict(it) }
        }
    }

    private fun prepareVpnStart(startId: Int, source: String): Boolean {
        // Attempt promotion even for rejected commands: this acknowledges startForegroundService's
        // contract before stopSelf. API 34+ eligibility failures are caught, not allowed to escape.
        try {
            notifications.enter()
            if (VpnService.prepare(this) == null) return true
            failVpnStartBeforeQueue(startId, source, null)
        } catch (exception: Exception) {
            failVpnStartBeforeQueue(startId, source, exception)
        }
        return false
    }

    private fun failVpnStartBeforeQueue(startId: Int, source: String, exception: Exception?) {
        val message = "VPN $source rejected before foreground promotion; authorization or FGS eligibility is unavailable"
        logError(TAG, message, exception)
        addLog(getString(R.string.vpn_start_denied))
        commands.lifecycleRequests.nextRequest()
        VpnRuntimeState.protectionError.value = null
        dns.updateLifecycleState(VpnLifecycleState.FAILED)
        stopService(Intent(this, VpnRecoveryService::class.java))
        stopForeground(STOP_FOREGROUND_REMOVE)
        // Accepted intent writes have already entered the process-scoped writer and survive actor cancellation.
        stopSelfResult(startId)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        if (!VpnRuntimeState.isCurrent(this) || !dns.isVpnRunning) return
        resolvers.refreshLabel()
        notifications.refresh()
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= MEMORY_TRIM_CLEAR_CACHE_LEVEL) {
            dns.clearMemoryCache()
        }
    }

    override fun onLowMemory() {
        super.onLowMemory()
        dns.clearMemoryCache()
    }

    private suspend fun startVpn(requestGeneration: Long) {
        if (!commands.isCurrentStartRequest(requestGeneration) || !lifecycleStateFlow.value.canStart) return

        VpnRuntimeState.protectionError.value = null
        dns.updateLifecycleState(VpnLifecycleState.STARTING)
        var establishedFd: ParcelFileDescriptor? = null
        try {
            notifications.enter()
            // The VPN is already foreground; the keeper promotes itself only while authorized.
            startService(Intent(this, VpnRecoveryService::class.java))

            policy.reloadDomainPolicy(requestGeneration)
            if (!commands.isCurrentStartRequest(requestGeneration)) {
                abandonSupersededStartup()
                return
            }
            val bypassed = resolvers.loadForStart { commands.isCurrentStartRequest(requestGeneration) }
            if (bypassed == null) {
                abandonSupersededStartup()
                return
            }
            val configuration = configureDnsTunnel(bypassed) {
                commands.lifecycleRequests.isCurrent(requestGeneration)
            }
            if (configuration == null || !commands.isCurrentStartRequest(requestGeneration)) {
                abandonSupersededStartup()
                return
            }
            // Wait before establishing the interface so we do not capture DNS with no reader.
            if (!NativeDnsTcpRuntime.awaitPreviousExit { commands.lifecycleRequests.isCurrent(requestGeneration) }) {
                if (!commands.isCurrentStartRequest(requestGeneration)) {
                    abandonSupersededStartup()
                } else {
                    failProtection(R.string.vpn_tcp_still_stopping)
                }
                return
            }
            val manager = getSystemService(ConnectivityManager::class.java)
            val defaultNetwork = manager?.activeNetwork
            val conflict = manager?.let { startupAddressConflict(it, defaultNetwork) }
            if (conflict != null) {
                stopForAddressConflict(conflict)
                return
            }
            val startupValidatedNetworkId = manager?.let { validatedDefaultNetworkBeforeVpn(it, defaultNetwork) }
            val descriptor = establishVpnTunnel(
                establish = { configuration.builder.establish() },
                onUnavailable = {
                    if (!commands.isCurrentStartRequest(requestGeneration)) {
                        abandonSupersededStartup()
                    } else {
                        addLog(getString(R.string.vpn_interface_unavailable))
                        dns.updateLifecycleState(VpnLifecycleState.FAILED)
                        stopForegroundAfterStartupFailure()
                    }
                }
            ) ?: return

            establishedFd = descriptor
            testHooks.recordVpnTunnelChange()
            // Include rules saved while the VPN interface was being established.
            policy.reloadDomainPolicy(requestGeneration)
            if (!commands.isCurrentStartRequest(requestGeneration)) {
                releaseStartupDescriptor(descriptor)
                establishedFd = null
                abandonSupersededStartup()
                return
            }
            val session = VpnTunnelSession(descriptor, dns, serviceJob, commands::enqueue)
            tunnel = session
            establishedFd = null // Only the session may close the descriptor from here on.
            var reading = false
            try {
                session.awaitTcpStartup()
                if (!commands.isCurrentStartRequest(requestGeneration)) {
                    abandonSupersededStartup()
                    return
                }
                VpnRuntimeState.bypassedPackages.value = configuration.bypassedPackages
                dns.updateLifecycleState(VpnLifecycleState.RUNNING)
                val startupNetworkReady = networks.register(startupValidatedNetworkId)
                addLog(getString(R.string.vpn_protection_started_log))
                notifications.show(VpnLifecycleState.RUNNING)
                session.beginReading(startupNetworkReady)
                reading = true
            } finally {
                if (!reading && tunnel === session) cancelTunnelSession()
            }
        } catch (exception: CancellationException) {
            networks.unregister()
            establishedFd?.let(::releaseStartupDescriptor)
            dns.updateLifecycleState(VpnLifecycleState.STOPPED)
            throw exception
        } catch (exception: Exception) {
            networks.unregister()
            establishedFd?.let(::releaseStartupDescriptor)
            if (!commands.isCurrentStartRequest(requestGeneration)) {
                abandonSupersededStartup()
                return
            }
            logError(TAG, "VPN startup failed", exception)
            addLog(getString(if (exception is SecurityException) R.string.vpn_start_denied else R.string.vpn_start_error))
            dns.updateLifecycleState(VpnLifecycleState.FAILED)
            stopForegroundAfterStartupFailure()
        }
    }

    private fun releaseStartupDescriptor(descriptor: ParcelFileDescriptor) {
        runCatching { descriptor.close() }
            .onFailure { logWarning(TAG, "Could not close the startup tunnel descriptor") }
    }

    private fun stopForegroundAfterStartupFailure() {
        stopService(Intent(this, VpnRecoveryService::class.java))
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            .onFailure { logWarning(TAG, "Could not remove the VPN startup notification") }
    }

    private fun abandonSupersededStartup() {
        networks.unregister()
        dns.updateLifecycleState(VpnLifecycleState.STOPPED)
        stopForegroundAfterStartupFailure()
    }

    private suspend fun handleTunnelEnded(command: LifecycleCommand.TunnelEnded) {
        if (!isCurrentTunnelEnded(
                endedGeneration = command.generation,
                currentGeneration = dns.tunnelGeneration,
                endedDescriptor = command.descriptor,
                currentDescriptor = tunnel?.descriptor,
                lifecycleState = lifecycleStateFlow.value
            )
        ) return

        if (BuildConfig.DEBUG) command.failure?.let { logError(TAG, it) }
        addLog(getString(R.string.vpn_tunnel_ended))
        stopVpn(finalState = VpnLifecycleState.FAILED)
    }

    // Destruction cannot suspend; the cancelled session closes its PFD on completion.
    private fun closeTunnelResources() {
        networks.unregister()
        VpnRuntimeState.policyStatus.value = RulePolicyStatus.NotLoaded
        val currentState = lifecycleStateFlow.value
        val finalState = currentState.stateAfterServiceDestroy()
        if (currentState.shouldSignalStoppingOnDestroy) {
            dns.updateLifecycleState(VpnLifecycleState.STOPPING)
        }
        cancelTunnelSession()
        dns.updateLifecycleState(finalState)
        dns.clearCaches()
        if (finalState != VpnLifecycleState.FAILED) {
            VpnRuntimeState.protectionError.value = null
        }
    }

    private fun cancelTunnelSession(): Job? {
        dns.invalidateSession()
        val current = tunnel ?: return null
        tunnel = null
        testHooks.recordVpnTunnelChange()
        return current.cancel()
    }

    private suspend fun restartTunnel(requestGeneration: Long) {
        if (!commands.isCurrentStartRequest(requestGeneration)) return
        addLog(getString(R.string.vpn_restarting_log))
        stopVpn()
        startVpn(requestGeneration)
    }

    private suspend fun stopForAddressConflict(conflict: VpnAddressConflict) {
        val messageResource = when (conflict) {
            VpnAddressConflict.IPV4 -> R.string.vpn_ipv4_address_conflict
            VpnAddressConflict.IPV6 -> R.string.vpn_ipv6_address_conflict
        }
        failProtection(messageResource)
    }

    private suspend fun failProtection(messageResource: Int) {
        VpnRuntimeState.protectionError.value = messageResource
        stopVpn(VpnLifecycleState.FAILED)
        addLog(getString(R.string.vpn_protection_error_log, getString(messageResource)))
    }

    private suspend fun stopVpn(finalState: VpnLifecycleState = VpnLifecycleState.STOPPED) {
        stopService(Intent(this, VpnRecoveryService::class.java))
        networks.unregister()
        VpnRuntimeState.policyStatus.value = RulePolicyStatus.NotLoaded
        addLog(getString(R.string.vpn_stopping_log))
        if (lifecycleStateFlow.value != VpnLifecycleState.STOPPED) {
            dns.updateLifecycleState(VpnLifecycleState.STOPPING)
            notifications.show(VpnLifecycleState.STOPPING)
        }

        // The completion callback closes the shared PFD only after every child has exited.
        val sessionJob = cancelTunnelSession()
        try {
            sessionJob?.join()
        } catch (exception: CancellationException) {
            throw exception
        } catch (exception: Exception) {
            logError(TAG, "Exception joining tunnel session during shutdown", exception)
        }

        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (exception: Exception) {
            logError(TAG, "Error stopping foreground service", exception)
        }

        dns.updateLifecycleState(finalState)
        dns.clearCaches()
        if (finalState == VpnLifecycleState.STOPPED) {
            VpnRuntimeState.protectionError.value = null
        }
        Log.i(TAG, "VPN stopped completely")
    }
}
