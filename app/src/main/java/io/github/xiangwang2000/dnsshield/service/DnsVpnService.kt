package io.github.xiangwang2000.dnsshield.service

import android.app.Notification
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.res.Configuration
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyAssembly
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyCacheKey
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyDecision
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyDiagnostics
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.blocking.PublicSuffixResolverStatus
import io.github.xiangwang2000.dnsshield.blocking.ReloadableDomainPolicy
import io.github.xiangwang2000.dnsshield.blocking.RuleBlocklistSource
import io.github.xiangwang2000.dnsshield.blocking.RulePolicyStatus
import io.github.xiangwang2000.dnsshield.data.AppDatabase
import io.github.xiangwang2000.dnsshield.data.BypassedApp
import io.github.xiangwang2000.dnsshield.data.DnsResolverMode
import io.github.xiangwang2000.dnsshield.BuildConfig
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.logError
import io.github.xiangwang2000.dnsshield.logWarning
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import java.nio.channels.Channels
import java.io.FileInputStream
import java.io.FileOutputStream
import java.lang.ref.WeakReference
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import android.util.LruCache
import okhttp3.OkHttpClient
import okhttp3.ConnectionPool
import okhttp3.Dispatcher

class DnsVpnService : VpnService() {

    companion object {
        const val TAG = "DnsVpnService"
        const val ACTION_START = "io.github.xiangwang2000.dnsshield.service.START"
        const val ACTION_STOP = "io.github.xiangwang2000.dnsshield.service.STOP"
        const val ACTION_RESTART = "io.github.xiangwang2000.dnsshield.service.RESTART"
        const val ACTION_UPDATE_DNS = "io.github.xiangwang2000.dnsshield.service.UPDATE_DNS"
        const val EXTRA_RESOLVER_COMMAND_REVISION = "resolverCommandRevision"
        const val ACTION_CLEAR_LOGS = "io.github.xiangwang2000.dnsshield.service.CLEAR_LOGS"
        const val ACTION_RELOAD_DOMAIN_POLICY = "io.github.xiangwang2000.dnsshield.service.RELOAD_DOMAIN_POLICY"

        private const val MAX_CONCURRENT_DNS_QUERIES = 24
        private const val MAX_COALESCED_DNS_QUERY_WAITERS = 8
        private const val MEMORY_TRIM_CLEAR_CACHE_LEVEL = 60
        private const val NETWORK_CHANGE_DEBOUNCE_MS = 500L

        const val VPN_IP = DnsVpnAddresses.IPV4_CLIENT
        const val DUMMY_DNS_IP = DnsVpnAddresses.IPV4_DNS

        // Publish one lifecycle state for the UI and service notification.
        val lifecycleStateFlow = MutableStateFlow(VpnLifecycleState.STOPPED)
        private val _addressConflictMessageResourceFlow = MutableStateFlow<Int?>(null)
        val addressConflictMessageResourceFlow: StateFlow<Int?> = _addressConflictMessageResourceFlow.asStateFlow()
        private val _blockingPauseUntilElapsedRealtimeFlow = MutableStateFlow<Long?>(null)
        internal val blockingPauseUntilElapsedRealtimeFlow = _blockingPauseUntilElapsedRealtimeFlow.asStateFlow()
        private val _alwaysOnVpnEnabledFlow = MutableStateFlow<Boolean?>(null)
        internal val alwaysOnVpnEnabledFlow = _alwaysOnVpnEnabledFlow.asStateFlow()
        @Volatile private var activeService: WeakReference<DnsVpnService>? = null

        internal fun requestToggleBlockingPause(): Boolean =
            activeService?.get()?.toggleBlockingPause() == true

        internal fun refreshAlwaysOnVpnStatus() {
            val service = activeService?.get()
            _alwaysOnVpnEnabledFlow.value = if (
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && service?.isVpnRunning == true
            ) {
                service.systemAlwaysOnEnabled()
            } else {
                null
            }
        }

        private val _appliedBypassedAppPackageNamesFlow = MutableStateFlow<Set<String>>(emptySet())
        val appliedBypassedAppPackageNamesFlow = _appliedBypassedAppPackageNamesFlow.asStateFlow()
        private val _underlyingNetworkConnectivityFlow =
            MutableStateFlow(UnderlyingNetworkConnectivity.UNKNOWN)
        val underlyingNetworkConnectivityFlow = _underlyingNetworkConnectivityFlow.asStateFlow()
        internal val diagnosticsFlow = DnsLogRuntime.diagnosticsFlow
        val activeDnsFlow = MutableStateFlow("None")
        val dnsTransportStatusFlow = MutableStateFlow(DnsTransportStatus.IDLE)
        val liveLogsFlow = DnsLogRuntime.liveLogsFlow
        private val plaintextFallbackFence = DnsPlaintextFallbackFence()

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

        private fun closePlaintextFallbackSocketsAsync(resolverId: Int, revision: Long) {
            plaintextFenceCleanupScope.launch {
                plaintextFallbackFence.closeSocketsIfStillStrict(resolverId, revision)
            }
        }

        internal val testHooks = DnsVpnServiceTestHooks(
            plaintextFallbackFence = plaintextFallbackFence,
            closePlaintextFallbackSocketsAsync = ::closePlaintextFallbackSocketsAsync,
            replaceHttpClient = ::replaceHttpClientForTest,
            reportIpv4Overlap = { networkId ->
                val service = checkNotNull(activeService?.get())
                val registration = checkNotNull(service.networkCallbackRegistration)
                service.enqueueLifecycleCommand(
                    LifecycleCommand.NetworkAddressConflict(registration.token, networkId, vpnTunnelIpv4Overlap = true)
                )
            }
        )

        val liveDecisionEventsFlow = DnsLogRuntime.liveDecisionEventsFlow
        val rulePolicyStatusFlow = MutableStateFlow(RulePolicyStatus.NotLoaded)

        private val blockDecisionCache = LruCache<DomainPolicyCacheKey, DomainPolicyDecision>(1024)
        private val domainPolicy = ReloadableDomainPolicy()

        // Thread-safe singleton lock for OkHttpClient
        @Volatile private var okHttpClientInstance: OkHttpClient? = null
        private val dohEndpointClients = DohEndpointClientCache()

        fun getOkHttpClient(): OkHttpClient {
            return okHttpClientInstance ?: synchronized(this) {
                okHttpClientInstance ?: OkHttpClient.Builder()
                    .dns(DohBootstrapDns)
                    .dispatcher(
                        Dispatcher().apply {
                            maxRequestsPerHost = MAX_CONCURRENT_DNS_QUERIES
                        }
                    )
                    .connectTimeout(3, java.util.concurrent.TimeUnit.SECONDS)
                    .readTimeout(3, java.util.concurrent.TimeUnit.SECONDS)
                    .writeTimeout(3, java.util.concurrent.TimeUnit.SECONDS)
                    .callTimeout(DnsRequestDeadline.DEFAULT_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS)
                    .connectionPool(ConnectionPool(5, 5, java.util.concurrent.TimeUnit.MINUTES))
                    .build().also { okHttpClientInstance = it }
            }
        }

        private fun replaceHttpClientForTest(client: OkHttpClient?) {
            synchronized(this) {
                okHttpClientInstance?.connectionPool?.evictAll()
                okHttpClientInstance = client
            }
        }

        private fun resetOkHttpClientForUnderlyingNetworkChange() {
            synchronized(this) {
                val client = okHttpClientInstance ?: return
                client.connectionPool.evictAll()
                okHttpClientInstance = null
            }
        }

        fun getDoHUrl(ip: String): String? {
            return DohEndpointConfiguration.defaultUrlForIp(ip)
        }

        private fun clearMemoryCache(context: Context) {
            DnsAnswerCache.clear()
            blockDecisionCache.evictAll()
            addLog(context.getString(R.string.vpn_cache_cleared))
        }

        fun setUiForeground(isForeground: Boolean) = DnsLogRuntime.setUiForeground(isForeground)

        fun addLog(message: String) = DnsLogRuntime.addLog(message)

        fun clearLogs() = DnsLogRuntime.clearLogs()

        fun parseDomainName(dnsPayload: ByteArray): String {
            val parsed = DnsMessageValidator.parseQuery(dnsPayload)
            return if (parsed is DnsQueryParseResult.Valid) {
                parsed.query.question.domainName ?: "Unknown"
            } else {
                "Unknown"
            }
        }

        fun isAdOrTracker(
            domain: String,
            policyAssembly: DomainPolicyAssembly = domainPolicy.snapshot()
        ): Boolean = policyDecision(domain, policyAssembly).blocked

        private fun policyDecision(domain: String, policyAssembly: DomainPolicyAssembly): DomainPolicyDecision {
            val normalized = domain.lowercase().trim()
            if (normalized.isEmpty() || normalized == "unknown") return DomainPolicyDecision.DEFAULT_ALLOW

            val cacheKey = DomainPolicyCacheKey(normalized, policyAssembly)
            blockDecisionCache.get(cacheKey)?.let { return it }

            return policyAssembly.matcher.decisionFor(normalized).also {
                blockDecisionCache.put(cacheKey, it)
            }
        }

        // Standard, correct generation of synthetic DNS NXDOMAIN response packet
        fun buildNxDomainResponse(dnsPayload: ByteArray): ByteArray {
            val parsed = DnsMessageValidator.parseQuery(dnsPayload)
            require(parsed is DnsQueryParseResult.Valid) { "Cannot build NXDOMAIN for an invalid DNS query." }
            return DnsMessageValidator.buildNxDomainResponse(parsed.query)
        }
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private val serviceJob = SupervisorJob()
    private val serviceScope = CoroutineScope(serviceJob + Dispatchers.IO)
    private val lifecycleCommands = Channel<LifecycleCommand>(Channel.UNLIMITED)
    private val lifecycleRequests = VpnLifecycleRequestTracker()
    private val lifecycleCommandTracker = VpnLifecycleCommandTracker()
    private val lifecycleDispatchLock = Any()
    private val userIntentStore by lazy {
        VpnUserIntentStore(
            getSharedPreferences(VPN_SERVICE_PREFERENCES, Context.MODE_PRIVATE)
        )
    }
    @Volatile
    private var latestLifecycleStartId = 0

    private fun logUserIntentPersistenceFailure(
        action: String,
        consequence: String,
        exception: Exception? = null
    ) {
        val message = "Failed to persist explicit VPN $action intent; $consequence"
        logError(TAG, message, exception)
        addLog(message)
    }

    private fun enqueueLifecycleCommand(command: LifecycleCommand) {
        synchronized(lifecycleDispatchLock) {
            lifecycleCommandTracker.commandEnqueued()
            val result = lifecycleCommands.trySend(command)
            if (result.isFailure) {
                logError(TAG, "Failed to queue VPN lifecycle command", result.exceptionOrNull())
                lifecycleCommandTracker.commandCompleted()?.let { startId ->
                    serviceScope.launch(Dispatchers.Main.immediate) { stopSelfIfIdle(startId) }
                }
            }
        }
    }

    private fun completeLifecycleCommand() {
        lifecycleCommandTracker.commandCompleted()?.let(::stopSelfIfIdle)
    }

    private fun systemAlwaysOnEnabled(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isAlwaysOn

    private sealed class LifecycleCommand {
        data class Start(
            val startId: Int,
            val requestGeneration: Long,
            val intentWrite: VpnUserIntentWrite? = null
        ) : LifecycleCommand()
        data class Stop(
            val startId: Int,
            val intentWrite: VpnUserIntentWrite,
            val revoked: Boolean = false
        ) : LifecycleCommand()
        data class Restart(val startId: Int, val requestGeneration: Long) : LifecycleCommand()
        data class UpdateDns(
            val startId: Int,
            val command: ResolverUpdateCommand,
            val queueBarrier: Deferred<Unit>
        ) : LifecycleCommand()
        data class ClearLogs(val startId: Int) : LifecycleCommand()
        data class ReloadDomainPolicy(val startId: Int) : LifecycleCommand()
        data class NetworkAddressConflict(
            val callbackToken: Long,
            val networkId: Long?, // Null requests a fresh check of the physical default.
            val vpnTunnelIpv4Overlap: Boolean = false
        ) : LifecycleCommand()
        data class TunnelEnded(
            val generation: Long,
            val descriptor: ParcelFileDescriptor,
            val failure: String?
        ) : LifecycleCommand()
    }
    private val domainPolicyReloadMutex = Mutex()
    private var appliedLocalBlocklistIds: List<Long>? = null

    private val dnsStateLock = Any()
    private var resolverGeneration = 0
    private var underlyingNetworkGeneration = 0L
    private var systemDnsNetwork: Network? = null
    private var underlyingNetworkChangePending = false
    private val networkReadiness = DnsNetworkReadiness()
    private val systemDnsRouteWaiters = Semaphore(
        MAX_CONCURRENT_DNS_QUERIES * (1 + MAX_COALESCED_DNS_QUERY_WAITERS)
    )
    private val queryAdmission = BoundedDnsQueryAdmission<DnsQueryKey>(
        maxUniqueKeys = MAX_CONCURRENT_DNS_QUERIES,
        maxWaitersPerKey = MAX_COALESCED_DNS_QUERY_WAITERS
    )
    private val underlyingNetworkReducer = UnderlyingNetworkStateReducer()
    private val networkRecoveryTracker = UnderlyingNetworkRecoveryTracker()
    private val underlyingNetworkEventLock = Any()
    private val networkCallbackLock = Any()
    @Volatile private var networkCallbackToken = 0L
    @Volatile private var networkCallbackRegistration: VpnNetworkRegistration? = null
    private var networkStatusDebounceJob: Job? = null
    private val activeDnsLeaders = ConcurrentHashMap<Job, DnsStateSnapshot>()

    // Explicit, clean separation of VPN active running components from the general ServiceScope
    private var tunnelParentJob: Job? = null
    private var tunnelScope: CoroutineScope? = null
    private val tcpRuntimeLock = Any()
    private var tcpRuntime: NativeDnsTcpRuntime? = null
    private var tunnelInputOwner: VpnTunnelInputOwner? = null
    @Volatile private var tunnelGeneration = 0L

    private val upstreamResolver = DnsUpstreamResolver(
        plaintextFallbackFence = plaintextFallbackFence,
        protectUdpSocket = ::protect,
        protectTcpSocket = ::protect,
        getDohClient = { endpoints, endpoint ->
            dohEndpointClients.clientFor(getOkHttpClient(), endpoints, endpoint)
        },
        isCurrentDnsState = ::isCurrentDnsState
    )
    // Replaced under dnsStateLock when either the resolver or the network generation changes.
    private var udpPrimaryBackoff = UdpPrimaryBackoff()
    private val backgroundFailureLogLimiter = MonotonicIntervalGate(intervalMillis = 5_000)
    private val successfulTransportLogPolicy = BackgroundDnsLogPolicy()

    private val policyLoader by lazy { VpnDomainPolicyLoader(this, testHooks) }

    @Volatile private var isVpnRunning = false
    // Both pause fields are guarded by dnsStateLock.
    private var blockingPause: DnsBlockingPause? = null
    private var blockingPauseExpiryJob: Job? = null
    private val pauseWakeReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (blockingPauseUntilElapsedRealtimeFlow.value == null) return
            synchronized(dnsStateLock) { currentDomainPolicyLocked() }
        }
    }

    private var upstreamDnsServer = DnsServer(
        name = "Google DNS",
        primaryIp = "8.8.8.8",
        secondaryIp = "8.8.4.4",
        allowPlaintextFallback = false
    )

    private var upstreamDohEndpoints = DohEndpointConfiguration.endpoints(upstreamDnsServer)
    private var upstreamDohCandidates = DnsTransportPolicy.eligibleEndpoints(upstreamDohEndpoints)
    private var upstreamUdpEndpoints = udpEndpoints(upstreamDnsServer, BuildConfig.DNS_UPSTREAM_PORT)

    private fun updateResolverState(
        server: DnsServer,
        udpPort: Int = testHooks.upstreamOverride(this@DnsVpnService)?.second ?: BuildConfig.DNS_UPSTREAM_PORT
    ) {
        check(server.resolverMode != DnsResolverMode.SYSTEM || Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            getString(R.string.vpn_system_android_required)
        }
        val endpoints = DohEndpointConfiguration.endpoints(server)
        val candidates = DnsTransportPolicy.eligibleEndpoints(endpoints)
        val udpEndpoints = udpEndpoints(server, udpPort)
        synchronized(dnsStateLock) {
            upstreamDnsServer = server
            upstreamDohEndpoints = endpoints
            upstreamDohCandidates = candidates
            upstreamUdpEndpoints = udpEndpoints
            udpPrimaryBackoff = UdpPrimaryBackoff()
            resolverGeneration++
            clearDnsStateLocked()
            upstreamResolver.resetBackoff(resolverGeneration, underlyingNetworkGeneration)
            networkReadiness.signalChange()
        }
        dnsTransportStatusFlow.value = DnsTransportStatus.SETTINGS_UPDATED
    }

    private fun invalidatePolicyState() {
        synchronized(dnsStateLock) {
            clearDnsStateLocked()
        }
    }

    private suspend fun observeLocalBlocklistChanges() {
        lifecycleStateFlow.collectLatest { state ->
            if (state != VpnLifecycleState.RUNNING) return@collectLatest
            try {
                val dao = AppDatabase.getDatabase(this).localBlocklistDao()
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

    private suspend fun reloadDomainPolicy(requestGeneration: Long? = null) {
        domainPolicyReloadMutex.withLock {
            reloadDomainPolicySnapshot(requestGeneration)
        }
    }

    private suspend fun reloadDomainPolicySnapshot(requestGeneration: Long?) {
        try {
            val (assembly, rejectedRuleCount, enabledLocalBlocklistIds) = policyLoader.load()
            if (requestGeneration != null && !lifecycleRequests.isCurrent(requestGeneration)) return
            withContext(Dispatchers.Main.immediate) {
                if (requestGeneration != null && !lifecycleRequests.isCurrent(requestGeneration)) return@withContext
                domainPolicy.install(assembly) {
                    invalidatePolicyState()
                }
                appliedLocalBlocklistIds = enabledLocalBlocklistIds
                // Notify after publication so waiting queries observe the new policy identity.
                synchronized(dnsStateLock) { networkReadiness.signalChange() }
                if (rejectedRuleCount > 0) {
                    addLog(getString(R.string.vpn_rejected_rules, rejectedRuleCount))
                }
                rulePolicyStatusFlow.value = assembly.displayStatus.copy(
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

        addLog(DomainPolicyDiagnostics.details(rulePolicyStatusFlow.value).joinToString(" · ") { it.resolve(resources) })
    }

    private suspend fun reportDomainPolicyReloadFailure(exception: Exception) {
        val reason = exception.message?.takeIf(String::isNotBlank)
            ?: exception.javaClass.simpleName
        logError(TAG, "Failed to reload domain policy", exception)
        withContext(Dispatchers.Main.immediate) {
            rulePolicyStatusFlow.value = rulePolicyStatusFlow.value.copy(reloadError = reason)
        }
        addLog(getString(R.string.vpn_policy_reload_failed, reason))
    }

    private fun clearDnsStateLocked() {
        DnsAnswerCache.clear()
        blockDecisionCache.evictAll()
    }

    private fun toggleBlockingPause(): Boolean = synchronized(dnsStateLock) {
        if (activeService?.get() !== this || lifecycleStateFlow.value != VpnLifecycleState.RUNNING) return false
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
        _blockingPauseUntilElapsedRealtimeFlow.value = pause?.untilElapsedRealtimeMillis
        networkReadiness.signalChange()
        serviceScope.launch(Dispatchers.Main) {
            refreshRunningNotification()
        }
    }

    private fun refreshRunningNotification() {
        if (activeService?.get() !== this || lifecycleStateFlow.value != VpnLifecycleState.RUNNING) return
        runCatching {
            val manager = getSystemService(NotificationManager::class.java)
            manager?.notify(VPN_NOTIFICATION_ID, createNotification(VpnLifecycleState.RUNNING))
        }.onFailure { exception ->
            logWarning(TAG, "Unable to refresh protection notification", exception)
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
            dohCandidates = upstreamDohCandidates
        )
    }

    private fun isCurrentDnsState(state: DnsStateSnapshot): Boolean = synchronized(dnsStateLock) {
        isCurrentDnsStateLocked(state)
    }

    private fun isCurrentDnsStateLocked(state: DnsStateSnapshot): Boolean {
        return resolverGeneration == state.resolverGeneration &&
            underlyingNetworkGeneration == state.underlyingNetworkGeneration &&
            currentDomainPolicyLocked() === state.policyAssembly
    }

    private fun selectedUnderlyingNetworkId(): Long? = synchronized(underlyingNetworkEventLock) {
        underlyingNetworkReducer.snapshot().selectedNetworkId
    }

    private fun registerUnderlyingNetworkCallback(startupValidatedNetworkId: Long?): Deferred<Unit>? {
        val manager = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (manager == null) {
            addLog(getString(R.string.vpn_network_monitor_failed))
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
                _underlyingNetworkConnectivityFlow.value = state.connectivity
            }
        }
        testHooks.recordVpnTunnelNetworkSnapshot(initialState)
        scheduleNetworkStatusUpdate(
            token = registration.token,
            state = initialState,
            generation = currentUnderlyingNetworkGeneration(),
            dnsStateFenced = false
        )

        try {
            registration.register()
        } catch (exception: Exception) {
            unregisterUnderlyingNetworkCallback()
            logWarning(TAG, "Unable to register the underlying network callback", exception)
            addLog(getString(R.string.vpn_network_monitor_failed))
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
                    isVpnRunning = isVpnRunning
                )
            ) return

            transition = update(underlyingNetworkReducer) ?: return
            startupRouteConfirmed = registration.startupConfirmation.confirmsFirstRoute(transition.current)
            _underlyingNetworkConnectivityFlow.value = transition.current.connectivity
            testHooks.recordVpnTunnelNetworkSnapshot(transition.current, countChange = true)
            networkRecoveryTracker.observe(transition, System.nanoTime())
            val currentGeneration: Long
            dnsStateFenced = synchronized(dnsStateLock) {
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
                    DnsAnswerCache.clear()
                    upstreamResolver.resetBackoff(resolverGeneration, underlyingNetworkGeneration)
                }
                currentGeneration = underlyingNetworkGeneration
                fenced
            }
            if (dnsStateFenced) {
                activeDnsLeaders.forEach { (job, state) ->
                    if (state.underlyingNetworkGeneration != currentGeneration) {
                        job.cancel(CancellationException("Underlying network changed"))
                    }
                }
            }
            generation = currentGeneration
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

    private fun currentUnderlyingNetworkGeneration(): Long = synchronized(dnsStateLock) {
        underlyingNetworkGeneration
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
            val routeChangePending = synchronized(dnsStateLock) {
                if (generation != underlyingNetworkGeneration) return
                underlyingNetworkChangePending
            }
            if (!shouldReplaceNetworkStatusDebounce(routeChangePending, dnsStateFenced)) return
            networkStatusDebounceJob?.cancel()
            networkStatusDebounceJob = serviceScope.launch {
                // System DNS binds to the selected network Android has just validated.
                val systemRouteConfirmed = dnsStateFenced && hasNewValidatedRoute && synchronized(dnsStateLock) {
                    upstreamDnsServer.resolverMode == DnsResolverMode.SYSTEM &&
                        systemDnsNetwork?.networkHandle == state.selectedNetworkId
                }
                if (!startupRouteConfirmed && !systemRouteConfirmed) delay(NETWORK_CHANGE_DEBOUNCE_MS)
                if (token != networkCallbackToken || !isVpnRunning) return@launch
                if (generation != currentUnderlyingNetworkGeneration()) return@launch
                val currentState = underlyingNetworkReducer.snapshot()
                if (!dnsStateFenced && currentState != state) return@launch
                if (dnsStateFenced) {
                    resetOkHttpClientForUnderlyingNetworkChange()
                }

                val latestState = synchronized(underlyingNetworkEventLock) {
                    underlyingNetworkReducer.snapshot().also { state ->
                        _underlyingNetworkConnectivityFlow.value = state.connectivity
                    }
                }
                val recoveryMeasurement = if (
                    latestState.connectivity == UnderlyingNetworkConnectivity.ONLINE
                ) completeNetworkRecoveryMeasurement() else null
                val primary = synchronized(dnsStateLock) { upstreamDnsServer.primaryIp }
                addLog(networkStatusMessage(primary, latestState, generation, dnsStateFenced, recoveryMeasurement))
                if (lifecycleStateFlow.value == VpnLifecycleState.RUNNING) {
                    runCatching {
                        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                        manager.notify(VPN_NOTIFICATION_ID, createNotification(VpnLifecycleState.RUNNING))
                    }.onFailure { exception ->
                        logWarning(TAG, "Unable to refresh notification after network change", exception)
                    }
                }
                if (dnsStateFenced) {
                    val released = synchronized(dnsStateLock) {
                        if (
                            generation != underlyingNetworkGeneration ||
                            !isCurrentUnderlyingNetworkCallback(
                                token = token,
                                currentToken = networkCallbackToken,
                                registeredToken = networkCallbackRegistration?.token,
                                isVpnRunning = isVpnRunning
                            )
                        ) {
                            false
                        } else {
                            underlyingNetworkChangePending = false
                            networkReadiness.signalChange()
                            registration.startupNetworkReady?.complete(Unit)
                            true
                        }
                    }
                    if (!released) return@launch
                }
            }
        }
    }

    private fun unregisterUnderlyingNetworkCallback() {
        val registration = synchronized(networkCallbackLock) {
            networkCallbackToken++
            networkStatusDebounceJob?.cancel()
            networkStatusDebounceJob = null
            networkCallbackRegistration.also { networkCallbackRegistration = null }
        }
        synchronized(underlyingNetworkEventLock) {
            underlyingNetworkReducer.clear()
            _underlyingNetworkConnectivityFlow.value = UnderlyingNetworkConnectivity.UNKNOWN
            networkRecoveryTracker.clear()
        }
        synchronized(dnsStateLock) {
            systemDnsNetwork = null
            underlyingNetworkChangePending = false
            networkReadiness.signalChange()
        }
        registration?.unregister()
    }

    private fun completeNetworkRecoveryMeasurement(): NetworkRecoveryMeasurement? =
        networkRecoveryTracker.takeCompletedMeasurement()

    private fun recordNetworkRecoveryFailure() {
        networkRecoveryTracker.recordFailure()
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

    override fun onCreate() {
        super.onCreate()
        activeService = WeakReference(this)
        ContextCompat.registerReceiver(
            this,
            pauseWakeReceiver,
            IntentFilter(Intent.ACTION_SCREEN_ON),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        createVpnNotificationChannel(this)
        serviceScope.launch(Dispatchers.Main.immediate) { observeLocalBlocklistChanges() }
        serviceScope.launch(Dispatchers.Main.immediate) {
            for (command in lifecycleCommands) {
                try {
                    when (command) {
                        is LifecycleCommand.Start -> {
                            val intentPersisted = command.intentWrite?.let { persistExplicitStart(it) } ?: true
                            if (intentPersisted && isCurrentStartRequest(command.requestGeneration)) {
                                startVpn(command.requestGeneration)
                            } else if (
                                lifecycleStateFlow.value == VpnLifecycleState.STOPPED ||
                                lifecycleStateFlow.value == VpnLifecycleState.FAILED
                            ) {
                                stopSelfIfIdle(command.startId)
                            }
                        }
                        is LifecycleCommand.Stop -> {
                            persistUserIntent(
                                command.intentWrite,
                                action = if (command.revoked) "revoke" else "stop",
                                consequence = "VPN shutdown will continue"
                            )
                            stopVpn()
                            stopSelfIfIdle(command.startId)
                        }
                        is LifecycleCommand.Restart -> {
                            if (isCurrentStartRequest(command.requestGeneration)) {
                                restartTunnel(command.requestGeneration)
                            }
                            if (lifecycleStateFlow.value == VpnLifecycleState.STOPPED ||
                                lifecycleStateFlow.value == VpnLifecycleState.FAILED) {
                                stopSelfIfIdle(command.startId)
                            }
                        }
                        is LifecycleCommand.UpdateDns -> {
                            try {
                                command.queueBarrier.await()
                                val applied = ResolverCommandRuntime.serviceFence.applyLatestActive(
                                    command = command.command,
                                    readActive = {
                                        withContext(Dispatchers.IO) {
                                            AppDatabase.getDatabase(this@DnsVpnService)
                                                .dnsDao()
                                                .getActiveDnsServer()
                                        }
                                    },
                                    apply = { server ->
                                        applyStoredPlaintextFallbackPolicy(
                                            server.id,
                                            command.command.revision,
                                            server.allowPlaintextFallback
                                        )
                                        if (upstreamDnsServer != server) updateResolverState(server)
                                        val label = resolverDisplayName(server)
                                        activeDnsFlow.value = label
                                        addLog(getString(R.string.vpn_resolver_applied, label))
                                    }
                                )
                                if (applied == false) {
                                    addLog(getString(R.string.vpn_active_resolver_missing))
                                }
                            } catch (exception: CancellationException) {
                                throw exception
                            } catch (exception: Exception) {
                                logError(TAG, "Failed to apply queued DNS update", exception)
                            }
                            stopSelfIfIdle(command.startId)
                        }
                        is LifecycleCommand.ClearLogs -> {
                            clearLogs()
                            stopSelfIfIdle(command.startId)
                        }
                        is LifecycleCommand.ReloadDomainPolicy -> {
                            // A rule saved while running can arrive after STOP with a newer startId.
                            if (lifecycleStateFlow.value == VpnLifecycleState.RUNNING) reloadDomainPolicy()
                            stopSelfIfIdle(command.startId)
                        }
                        is LifecycleCommand.TunnelEnded -> handleTunnelEnded(command)
                        is LifecycleCommand.NetworkAddressConflict -> {
                            val manager = synchronized(networkCallbackLock) {
                                networkCallbackRegistration?.takeIf { it.token == command.callbackToken }?.manager
                            }
                            if (manager != null) {
                                val selectedId = selectedUnderlyingNetworkId()
                                val candidateId = command.networkId ?: selectedId
                                @Suppress("DEPRECATION")
                                val network = when {
                                    candidateId == null -> manager.physicalDefaultForAddressCheck()
                                    Build.VERSION.SDK_INT >= Build.VERSION_CODES.P -> Network.fromNetworkHandle(candidateId)
                                    else -> manager.allNetworks.firstOrNull { it.networkHandle == candidateId }
                                }
                                if (network != null) {
                                    networkAddressConflict(manager, network, selectedId, command.vpnTunnelIpv4Overlap) {
                                        manager.physicalDefaultForAddressCheck()?.networkHandle
                                    }?.let { stopForAddressConflict(it) }
                                }
                            }
                        }
                    }
                } finally {
                    completeLifecycleCommand()
                }
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestLifecycleStartId = startId
        when (intent?.action) {
            ACTION_START -> {
                synchronized(lifecycleDispatchLock) {
                    val requestGeneration = lifecycleRequests.nextRequest()
                    if (!prepareVpnStart(startId, "explicit start")) return START_NOT_STICKY
                    val intentWrite = userIntentStore.stageExplicitStart()
                    addLog("Starting service command received")
                    enqueueLifecycleCommand(
                        LifecycleCommand.Start(startId, requestGeneration, intentWrite)
                    )
                }
            }
            ACTION_STOP -> {
                synchronized(lifecycleDispatchLock) {
                    lifecycleRequests.nextRequest()
                    val intentWrite = userIntentStore.stageExplicitStop()
                    addLog("Stopping service command received")
                    stopService(Intent(this, VpnRecoveryService::class.java))
                    enqueueLifecycleCommand(LifecycleCommand.Stop(startId, intentWrite))
                }
            }
            ACTION_RESTART -> {
                synchronized(lifecycleDispatchLock) {
                    addLog("Restarting service command received")
                    val requestGeneration = lifecycleRequests.nextRequest()
                    if (userIntentStore.snapshot().shouldRecoverFromSystemStart(systemAlwaysOnEnabled())) {
                        if (!prepareVpnStart(startId, "restart")) return START_NOT_STICKY
                        enqueueLifecycleCommand(LifecycleCommand.Restart(startId, requestGeneration))
                    } else {
                        finishIgnoredSystemStart(startId)
                    }
                }
            }
            ACTION_UPDATE_DNS -> {
                val resolverId = intent.getIntExtra("resolverId", -1)
                val requestedRevision = if (intent.hasExtra(EXTRA_RESOLVER_COMMAND_REVISION)) {
                    intent.getLongExtra(EXTRA_RESOLVER_COMMAND_REVISION, 0L)
                } else {
                    null
                }
                val submission = ResolverCommandRuntime.coordinator.submitReceived(requestedRevision) { }
                enqueueLifecycleCommand(
                    LifecycleCommand.UpdateDns(
                        startId,
                        ResolverUpdateCommand(resolverId, submission.revision),
                        submission.result
                    )
                )
            }
            ACTION_CLEAR_LOGS -> {
                enqueueLifecycleCommand(LifecycleCommand.ClearLogs(startId))
            }
            ACTION_RELOAD_DOMAIN_POLICY -> {
                enqueueLifecycleCommand(LifecycleCommand.ReloadDomainPolicy(startId))
            }
            null, VpnService.SERVICE_INTERFACE -> {
                synchronized(lifecycleDispatchLock) {
                    val userIntent = userIntentStore.snapshot()
                    if (userIntent.shouldRecoverFromSystemStart(systemAlwaysOnEnabled())) {
                        addLog("System recovery command received; restoring the requested VPN state")
                        val requestGeneration = lifecycleRequests.nextRequest()
                        if (!prepareVpnStart(startId, "system recovery")) return START_NOT_STICKY
                        enqueueLifecycleCommand(LifecycleCommand.Start(startId, requestGeneration))
                    } else {
                        finishIgnoredSystemStart(startId)
                    }
                }
            }
        }
        return if (userIntentStore.snapshot().shouldUseStickyServiceStart(systemAlwaysOnEnabled())) {
            START_STICKY
        } else {
            START_NOT_STICKY
        }
    }

    private fun prepareVpnStart(startId: Int, source: String): Boolean {
        // Attempt promotion even for rejected commands: this acknowledges startForegroundService's
        // contract before stopSelf. API 34+ eligibility failures are caught, not allowed to escape.
        try {
            enterForeground(createNotification(VpnLifecycleState.STARTING))
            if (VpnService.prepare(this) == null) return true
            failVpnStartBeforeQueue(startId, source, null)
        } catch (exception: Exception) {
            failVpnStartBeforeQueue(startId, source, exception)
        }
        return false
    }

    private fun finishIgnoredSystemStart(startId: Int) {
        if (!prepareVpnStart(startId, "ignored system start")) return
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelfIfIdle(startId)
    }

    private fun failVpnStartBeforeQueue(startId: Int, source: String, exception: Exception?) {
        val message = "VPN $source rejected before foreground promotion; authorization or FGS eligibility is unavailable"
        logError(TAG, message, exception)
        addLog(message)
        lifecycleRequests.nextRequest()
        updateLifecycleState(VpnLifecycleState.FAILED)
        stopService(Intent(this, VpnRecoveryService::class.java))
        stopForeground(STOP_FOREGROUND_REMOVE)
        // Accepted intent writes have already entered the process-scoped writer and survive actor cancellation.
        stopSelfResult(startId)
    }

    override fun onDestroy() {
        unregisterReceiver(pauseWakeReceiver)
        if (activeService?.get() === this) {
            activeService = null
            refreshAlwaysOnVpnStatus()
        }
        lifecycleRequests.nextRequest()
        lifecycleCommands.close()
        closeTunnelResources()
        serviceJob.cancel()
        super.onDestroy()
    }

    override fun onRevoke() {
        addLog("VPN connection revoked by system settings")
        synchronized(lifecycleDispatchLock) {
            lifecycleRequests.nextRequest()
            val intentWrite = userIntentStore.stageAuthorizationRevoke()
            stopService(Intent(this, VpnRecoveryService::class.java))
            // The superclass stops unconditionally; the queued STOP persists intent and uses startId-aware cleanup.
            enqueueLifecycleCommand(
                LifecycleCommand.Stop(
                    latestLifecycleStartId,
                    intentWrite,
                    revoked = true
                )
            )
        }
    }

    private fun isCurrentStartRequest(requestGeneration: Long): Boolean =
        userIntentStore.snapshot().shouldAcceptStartRequest(
            isCurrentRequest = lifecycleRequests.isCurrent(requestGeneration),
            systemAlwaysOn = systemAlwaysOnEnabled()
        )

    private suspend fun persistExplicitStart(write: VpnUserIntentWrite): Boolean {
        if (persistUserIntent(write, "start", "VPN startup is cancelled")) return true

        userIntentStore.stageFailedStartFallback(write)?.let { fallback ->
            persistUserIntent(
                fallback,
                "failed-start fallback",
                "in-process recovery is blocked, but a fresh process may read the previous persisted intent"
            )
        }
        return false
    }

    private suspend fun persistUserIntent(
        write: VpnUserIntentWrite,
        action: String,
        consequence: String
    ): Boolean {
        val persisted = try {
            userIntentStore.persist(write)
        } catch (exception: CancellationException) {
            throw exception
        } catch (exception: Exception) {
            logUserIntentPersistenceFailure(action, consequence, exception)
            return false
        }
        if (!persisted) logUserIntentPersistenceFailure(action, consequence)
        return persisted
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        synchronized(dnsStateLock) {
            if (activeService?.get() !== this || lifecycleStateFlow.value != VpnLifecycleState.RUNNING) return
            activeDnsFlow.value = resolverDisplayName(upstreamDnsServer)
        }
        refreshRunningNotification()
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= MEMORY_TRIM_CLEAR_CACHE_LEVEL) {
            clearMemoryCache(this)
        }
    }

    override fun onLowMemory() {
        super.onLowMemory()
        clearMemoryCache(this)
    }

    private suspend fun startVpn(requestGeneration: Long) {
        if (!isCurrentStartRequest(requestGeneration) || !lifecycleStateFlow.value.canStart) return

        _addressConflictMessageResourceFlow.value = null
        updateLifecycleState(VpnLifecycleState.STARTING)
        var establishedFd: ParcelFileDescriptor? = null
        try {
            val notification = createNotification(VpnLifecycleState.STARTING)
            enterForeground(notification)
            // The VPN is already foreground; the keeper promotes itself only while authorized.
            startService(Intent(this, VpnRecoveryService::class.java))

            reloadDomainPolicy(requestGeneration)
            if (!isCurrentStartRequest(requestGeneration)) {
                abandonSupersededStartup()
                return
            }
            var bypassedList: List<BypassedApp> = emptyList()
            while (true) {
                yield()
                if (!isCurrentStartRequest(requestGeneration)) {
                    abandonSupersededStartup()
                    return
                }
                ResolverCommandRuntime.coordinator.awaitPriorCommands()
                val resolverRevision = ResolverCommandRuntime.revisions.current()
                val (activeServer, bypassedApps) = withContext(Dispatchers.IO) {
                    val database = AppDatabase.getDatabase(this@DnsVpnService)
                    database.dnsDao().getActiveDnsServer() to database.dnsDao().getBypassedAppsList()
                }
                if (!isCurrentStartRequest(requestGeneration)) {
                    abandonSupersededStartup()
                    return
                }
                val testUpstream = testHooks.upstreamOverride(this@DnsVpnService)
                val candidate = if (testUpstream != null) DnsServer(
                    name = "VPN tunnel loopback DNS",
                    primaryIp = testUpstream.first,
                    secondaryIp = testUpstream.first,
                    allowPlaintextFallback = true
                ) else activeServer ?: DnsServer(
                    name = "Google DNS",
                    primaryIp = "8.8.8.8",
                    secondaryIp = "8.8.4.4",
                    allowPlaintextFallback = false
                )
                val applied = ResolverCommandRuntime.revisions.applyIfCurrent(resolverRevision) {
                    applyStoredPlaintextFallbackPolicy(
                        candidate.id,
                        resolverRevision,
                        candidate.allowPlaintextFallback
                    )
                    updateResolverState(candidate, testUpstream?.second ?: BuildConfig.DNS_UPSTREAM_PORT)
                    dnsTransportStatusFlow.value = DnsTransportStatus.IDLE
                    val label = resolverDisplayName(candidate)
                    activeDnsFlow.value = label
                    addLog("Database loaded. Upstream DNS: $label")
                    true
                } == true
                if (applied) {
                    bypassedList = bypassedApps
                    break
                }
            }
            if (BuildConfig.VPN_TUNNEL_DEVICE_TEST) {
                addLog("VPN tunnel validation ignores saved app bypass rules and is limited to the test packages.")
            } else {
                addLog("Loaded " + bypassedList.size + " apps to exempt/bypass DNS VPN")
            }

            // Keep establish() on the service dispatcher so destruction cannot race descriptor ownership.
            val builder = Builder()
                .setSession("DNS Shield")
                .setBlocking(true)
                // Only the two virtual DNS host routes enter this tunnel.
                .allowFamily(android.system.OsConstants.AF_INET6)
                .setMtu(DnsResponsePacketBuilder.TUN_MTU_BYTES)
                .addAddress(VPN_IP, 32)
                .addRoute(DUMMY_DNS_IP, 32)
                .addDnsServer(DUMMY_DNS_IP)
                .addAddress(DnsVpnAddresses.IPV6_CLIENT, 128)
                .addRoute(DnsVpnAddresses.IPV6_DNS, 128)
                .addDnsServer(DnsVpnAddresses.IPV6_DNS)

            val appliedBypassedAppPackageNames = if (testHooks.isolatePackages) {
                builder.addAllowedApplication(packageName)
                runCatching { builder.addAllowedApplication("$packageName.test") }
                    .onFailure { logWarning(TAG, "Could not include the instrumentation package in the test VPN") }
                addLog("Device validation VPN is limited to $packageName")
                emptySet()
            } else {
                applyVpnAppExclusions(
                    apps = bypassedList,
                    disallow = { builder.addDisallowedApplication(it) },
                    onApplied = { addLog("Exempted app: " + it.appName + " (" + it.packageName + ")") },
                    logSummary = { Log.i(TAG, it) }
                )
            }

            yield()
            if (!isCurrentStartRequest(requestGeneration)) {
                abandonSupersededStartup()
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
                establish = { builder.establish() },
                onUnavailable = {
                    if (!isCurrentStartRequest(requestGeneration)) {
                        abandonSupersededStartup()
                    } else {
                        addLog("Error: Failed to establish VPN interface (null)")
                        updateLifecycleState(VpnLifecycleState.FAILED)
                        stopForegroundAfterStartupFailure()
                    }
                }
            ) ?: return

            establishedFd = descriptor
            testHooks.recordVpnTunnelChange()
            // Include rules saved while the VPN interface was being established.
            reloadDomainPolicy(requestGeneration)
            if (!isCurrentStartRequest(requestGeneration)) {
                releaseStartupDescriptor(descriptor)
                establishedFd = null
                abandonSupersededStartup()
                return
            }
            val inputOwner = VpnTunnelInputOwner()
            val generation = ++tunnelGeneration
            val activeJob = SupervisorJob(serviceJob)
            activeJob.invokeOnCompletion {
                runCatching { inputOwner.stop() }
                    .onFailure { logError(TAG, "Error releasing tunnel input", it) }
                runCatching { descriptor.close() }
                    .onFailure { logError(TAG, "Error closing completed tunnel descriptor", it) }
            }
            val activeTunnelScope = CoroutineScope(activeJob + Dispatchers.IO)
            vpnInterface = descriptor
            tunnelInputOwner = inputOwner
            tunnelParentJob = activeJob
            tunnelScope = activeTunnelScope
            _appliedBypassedAppPackageNamesFlow.value = appliedBypassedAppPackageNames
            updateLifecycleState(VpnLifecycleState.RUNNING)
            val startupNetworkReady = registerUnderlyingNetworkCallback(startupValidatedNetworkId)
            addLog(getString(R.string.vpn_protection_started_log))

            val activeNotification = createNotification(VpnLifecycleState.RUNNING)
            (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager)
                .notify(VPN_NOTIFICATION_ID, activeNotification)
            addLog("VPN Interface Established. Reading packets...")
            activeTunnelScope.launch {
                // Keep startup packets in the TUN until the first route fence has settled.
                // Taking DNS snapshots sooner could let initial callbacks cancel those queries.
                if (startupNetworkReady != null) {
                    withTimeoutOrNull(NETWORK_CHANGE_DEBOUNCE_MS) { startupNetworkReady.await() }
                }
                runOnTunnelReaderThread {
                    runTunnel(descriptor, generation, inputOwner)
                }
            }
            establishedFd = null
        } catch (exception: CancellationException) {
            unregisterUnderlyingNetworkCallback()
            establishedFd?.let(::releaseStartupDescriptor)
            updateLifecycleState(VpnLifecycleState.STOPPED)
            throw exception
        } catch (exception: Exception) {
            unregisterUnderlyingNetworkCallback()
            establishedFd?.let(::releaseStartupDescriptor)
            if (!isCurrentStartRequest(requestGeneration)) {
                abandonSupersededStartup()
                return
            }
            addLog("VPN failed to start: " + exception.message)
            updateLifecycleState(VpnLifecycleState.FAILED)
            stopForegroundAfterStartupFailure()
        }
    }

    private fun releaseStartupDescriptor(descriptor: ParcelFileDescriptor) {
        if (vpnInterface === descriptor) {
            cancelTunnelSession()
        } else {
            runCatching { descriptor.close() }
                .onFailure { logWarning(TAG, "Could not close the startup tunnel descriptor") }
        }
    }

    private fun stopForegroundAfterStartupFailure() {
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            .onFailure { logWarning(TAG, "Could not remove the VPN startup notification") }
    }

    private fun abandonSupersededStartup() {
        unregisterUnderlyingNetworkCallback()
        updateLifecycleState(VpnLifecycleState.STOPPED)
        stopForegroundAfterStartupFailure()
    }

    private val packetHandler = VpnDnsPacketHandler { packet, receivedAtNanos, writer ->
        handleDnsQuery(packet, receivedAtNanos, writer)
    }

    private fun runTunnel(descriptor: ParcelFileDescriptor, generation: Long, inputOwner: VpnTunnelInputOwner) {
        var tcp: NativeDnsTcpRuntime? = null
        runVpnTunnelReader(
            openInput = {
                inputOwner.open { Channels.newInputStream(FileInputStream(descriptor.fileDescriptor).channel) }
            },
            openOutput = { FileOutputStream(descriptor.fileDescriptor) },
            isActive = { isVpnRunning && generation == tunnelGeneration },
            onOutputOpened = { outputStream ->
                synchronized(tcpRuntimeLock) {
                    if (isVpnRunning && generation == tunnelGeneration) {
                        NativeDnsTcpRuntime(
                            handler = { payload, send -> kotlinx.coroutines.runBlocking { packetHandler.handleTcpQuery(payload, send) } },
                            sendPacket = { packet -> synchronized(outputStream) { outputStream.write(packet) } },
                            onFailure = {
                                // Wake the reader; TunnelEnded owns lifecycle cleanup and the PFD.
                                runCatching { inputOwner.stop() }
                                    .onFailure { logError(TAG, "Error waking failed tunnel input", it) }
                            }
                        ).also { active ->
                            tcpRuntime = active
                            active.start()
                            tcp = active
                        }
                    }
                }
            },
            handlePacket = { buffer, readBytes, outputStream ->
                if (tcp?.offer(buffer, readBytes) != true) packetHandler.handlePacket(buffer, readBytes, outputStream)
            },
            onOutputClosing = {
                val active = synchronized(tcpRuntimeLock) { tcpRuntime.also { tcpRuntime = null } }
                active?.close()
                tcp = null
            },
            onEnded = { failure ->
                runCatching { inputOwner.stop() }
                    .onFailure { logError(TAG, "Error releasing ended tunnel input", it) }
                enqueueLifecycleCommand(
                    LifecycleCommand.TunnelEnded(generation, descriptor, failure)
                )
            }
        )
    }

    private fun handleDnsQuery(
        dnsPacket: DnsClientQuery,
        receivedAtNanos: Long,
        responseWriter: DnsResponseWriter,
        request: DnsDiagnosticMetrics.Request = DnsLogRuntime.beginDnsRequest(receivedAtNanos),
        resumedFrom: DnsStateSnapshot? = null
    ) {
        val dnsState = snapshotDnsState()
        if (resumedFrom != null &&
            (dnsState.resolverGeneration != resumedFrom.resolverGeneration ||
                dnsState.policyAssembly !== resumedFrom.policyAssembly)
        ) {
            failDnsQuery(dnsPacket, responseWriter, request)
            return
        }
        val queryKey = DnsQueryKey(
            bytes = dnsPacket.payload,
            resolverGeneration = dnsState.resolverGeneration,
            underlyingNetworkGeneration = dnsState.underlyingNetworkGeneration,
            policyAssembly = dnsState.policyAssembly
        )
        val decision = resolveLocallyOrGetUpstreamDecision(dnsPacket, dnsState, queryKey, request, responseWriter) ?: return

        val activeScope = tunnelScope
        if (activeScope == null || !activeScope.isActive) {
            failDnsQuery(dnsPacket, responseWriter, request)
            return
        }

        if (resumedFrom == null && dnsState.server.resolverMode == DnsResolverMode.SYSTEM &&
            dnsState.systemDnsNetwork == null
        ) {
            // Always-on can bring up the tunnel before Android selects an underlay.
            // These queries have not been sent, so they can use the next route and
            // must take a new snapshot without extending their original deadline.
            if (!systemDnsRouteWaiters.tryAcquire()) {
                rejectDnsOverload(dnsPacket, responseWriter, request)
                return
            }
            val deadline = DnsRequestDeadline.fromReceivedAt(receivedAtNanos)
            activeScope.launch {
                val ready = networkReadiness.awaitReady(deadline) {
                    synchronized(dnsStateLock) {
                        when {
                            resolverGeneration != dnsState.resolverGeneration ||
                                currentDomainPolicyLocked() !== dnsState.policyAssembly ->
                                DnsNetworkReadiness.State.STALE
                            systemDnsNetwork == null || underlyingNetworkChangePending ->
                                DnsNetworkReadiness.State.WAITING
                            else -> DnsNetworkReadiness.State.READY
                        }
                    }
                }
                if (ready) {
                    handleDnsQuery(dnsPacket, receivedAtNanos, responseWriter, request, resumedFrom = dnsState)
                } else {
                    failDnsQuery(dnsPacket, responseWriter, request)
                }
            }.invokeOnCompletion { completion ->
                systemDnsRouteWaiters.release()
                if (completion != null) DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            }
            return
        }

        if (!isCurrentDnsState(dnsState)) {
            failDnsQuery(dnsPacket, responseWriter, request)
            return
        }
        if (decision == DomainPolicyDecision.USER_ALLOW) {
            DnsLogRuntime.recordDomainDecision(
                requireNotNull(dnsPacket.query.question.domainName), DnsDecisionReason.USER_RULE, DnsDecision.ALLOW
            )
        }

        val lease = when (val admission = queryAdmission.tryAdmit(queryKey)) {
            is DnsQueryAdmission.Leader -> admission.lease
            is DnsQueryAdmission.Waiter -> {
                DnsLogRuntime.recordCoalesced(request)
                admission.lease
            }
            DnsQueryAdmission.Rejected -> {
                rejectDnsOverload(dnsPacket, responseWriter, request)
                return
            }
        }
        val deadline = DnsRequestDeadline.fromReceivedAt(receivedAtNanos)
        val networkCancellationResponseSent = AtomicBoolean(false)
        val requestJob = activeScope.launch(start = CoroutineStart.LAZY) {
            try {
                val outcome = forwardAdmittedDnsQuery(
                    dnsPacket = dnsPacket,
                    dnsState = dnsState,
                    queryKey = queryKey,
                    deadline = deadline,
                    lease = lease,
                    request = request,
                    responseWriter = responseWriter
                )
                DnsLogRuntime.completeDnsRequest(request, outcome)
            } catch (exception: CancellationException) {
                DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
                if (isVpnRunning && activeScope.isActive && !isCurrentDnsState(dnsState)) {
                    if (lease.isLeader) queryAdmission.completeLeader(lease, null)
                    if (networkCancellationResponseSent.compareAndSet(false, true)) {
                        sendServFailResponse(dnsPacket, responseWriter)
                    }
                } else {
                    throw exception
                }
            } catch (exception: Exception) {
                logError(TAG, "Failed in DNS query coroutine", exception)
                if (lease.isLeader) queryAdmission.completeLeader(lease, null)
                sendServFailResponse(dnsPacket, responseWriter)
                DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            }
        }
        if (lease.isLeader) activeDnsLeaders[requestJob] = dnsState
        requestJob.invokeOnCompletion { completion ->
            DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            activeDnsLeaders.remove(requestJob)
            if (lease.isLeader) queryAdmission.completeLeader(lease, null)
            queryAdmission.release(lease)
            if (
                completion is CancellationException &&
                lease.isLeader &&
                isVpnRunning &&
                activeScope.isActive &&
                !isCurrentDnsState(dnsState) &&
                networkCancellationResponseSent.compareAndSet(false, true)
            ) {
                sendServFailResponse(dnsPacket, responseWriter)
            }
        }
        requestJob.start()
    }

    private fun failDnsQuery(
        packet: DnsClientQuery,
        responseWriter: DnsResponseWriter,
        request: DnsDiagnosticMetrics.Request
    ) {
        sendServFailResponse(packet, responseWriter)
        DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
    }

    private fun rejectDnsOverload(
        packet: DnsClientQuery,
        responseWriter: DnsResponseWriter,
        request: DnsDiagnosticMetrics.Request
    ) {
        DnsLogRuntime.recordOverload(request)
        failDnsQuery(packet, responseWriter, request)
        if (DnsLogRuntime.isUiForeground || backgroundFailureLogLimiter.tryAcquire()) {
            DnsLogRuntime.addDnsQueryLog(important = true) {
                getString(R.string.vpn_admission_overloaded, DnsLogFormatting.transactionId(packet.payload))
            }
        }
    }

    /** Null means this query was already answered locally, including errors. */
    private fun resolveLocallyOrGetUpstreamDecision(
        dnsPacket: DnsClientQuery,
        dnsState: DnsStateSnapshot,
        queryKey: DnsQueryKey,
        request: DnsDiagnosticMetrics.Request,
        responseWriter: DnsResponseWriter
    ): DomainPolicyDecision? {
        val domain = dnsPacket.query.question.domainName ?: "Unknown"
        val cachedResponse = try {
            DnsAnswerCache.lookup(queryKey, dnsPacket.query.transactionId)
        } catch (exception: Exception) {
            logError(TAG, "Failed to read DNS cache", exception)
            sendServFailResponse(dnsPacket, responseWriter)
            DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            return null
        }
        if (cachedResponse != null) {
            if (!sendResolvedResponseIfCurrent(dnsPacket, dnsState, cachedResponse, responseWriter)) {
                sendServFailResponse(dnsPacket, responseWriter)
                DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
                return null
            }
            DnsLogRuntime.recordCacheHit(request)
            DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.RESOLVED)
            // Answer hits bypass the block decision cache. Check only the captured user rules.
            if (dnsPacket.query.question.domainName != null && domain != "unknown" &&
                dnsState.policyAssembly.userRuleMatcher.decisionFor(domain) == DomainRuleAction.ALLOW
            ) {
                DnsLogRuntime.recordDomainDecision(domain, DnsDecisionReason.USER_RULE, DnsDecision.ALLOW)
            }
            DnsLogRuntime.addDnsQueryLog {
                getString(R.string.vpn_cached_answer, DnsLogFormatting.transactionId(dnsPacket.payload), domain, cachedResponse.size)
            }
            return null
        }

        val decision = try {
            policyDecision(domain, dnsState.policyAssembly)
        } catch (exception: Exception) {
            logError(TAG, "Failed to evaluate DNS block policy", exception)
            sendServFailResponse(dnsPacket, responseWriter)
            DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            return null
        }
        if (!decision.blocked) return decision

        val blockedResponse = DnsMessageValidator.buildNxDomainResponse(dnsPacket.query)
        if (!sendResolvedResponseIfCurrent(dnsPacket, dnsState, blockedResponse, responseWriter)) {
            sendServFailResponse(dnsPacket, responseWriter)
            DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            return null
        }
        DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.BLOCKED)
        val reason = if (decision == DomainPolicyDecision.USER_BLOCK) {
            DnsDecisionReason.USER_RULE
        } else {
            DnsDecisionReason.PROTECTION_LIST
        }
        DnsLogRuntime.recordDomainDecision(domain, reason)
        DnsLogRuntime.addDnsQueryLog { getString(R.string.vpn_query_blocked, domain) }
        return null
    }

    private fun sendResolvedResponseIfCurrent(
        dnsPacket: DnsClientQuery,
        dnsState: DnsStateSnapshot,
        response: ByteArray,
        responseWriter: DnsResponseWriter
    ): Boolean {
        val responseId = readUnsignedShort(response, 0)
        if (responseId != dnsPacket.query.transactionId &&
            DnsMessageValidator.hasSig0Response(response, dnsPacket.query, expectedTransactionId = responseId)
        ) return false

        return DnsResolvedResponseCommitter.sendIfCurrent(
            stateLock = dnsStateLock,
            isCurrent = { isCurrentDnsState(dnsState) },
            response = response,
            transactionIdSource = dnsPacket.payload,
            responseWriter = responseWriter
        )
    }

    private fun sendServFailResponse(
        dnsPacket: DnsClientQuery,
        responseWriter: DnsResponseWriter
    ) {
        recordNetworkRecoveryFailure()
        responseWriter.send(DnsMessageValidator.buildServFailResponse(dnsPacket.query))
    }

    private fun putCacheIfCurrentState(
        dnsState: DnsStateSnapshot,
        queryKey: DnsQueryKey,
        response: ValidatedDnsResponse
    ): Boolean {
        // Build a private copy outside the state lock. Only publish in the captured generation.
        val entry = DnsResponseCacheEntry.create(response) { SystemClock.elapsedRealtime() }
        return synchronized(dnsStateLock) {
            if (!isCurrentDnsStateLocked(dnsState)) return@synchronized false
            if (entry != null) {
                DnsAnswerCache.store(queryKey, entry)
            }
            true
        }
    }

    private suspend fun forwardAdmittedDnsQuery(
        dnsPacket: DnsClientQuery,
        dnsState: DnsStateSnapshot,
        queryKey: DnsQueryKey,
        deadline: DnsRequestDeadline,
        lease: BoundedDnsQueryAdmission.Lease<DnsQueryKey>,
        request: DnsDiagnosticMetrics.Request,
        responseWriter: DnsResponseWriter
    ): DnsClientTerminalOutcome {
        val dnsPayload = dnsPacket.payload
        val query = dnsPacket.query
        val domain = query.question.domainName ?: "Unknown"
        if (!isCurrentDnsState(dnsState)) {
            if (lease.isLeader) queryAdmission.completeLeader(lease, null)
            sendServFailResponse(dnsPacket, responseWriter)
            return DnsClientTerminalOutcome.FAILED
        }
        if (lease.isLeader && !awaitStableUnderlyingNetwork(dnsState, deadline)) {
            queryAdmission.completeLeader(lease, null)
            sendServFailResponse(dnsPacket, responseWriter)
            return DnsClientTerminalOutcome.FAILED
        }
        val sharedResponse = if (lease.isLeader) {
            try {
                val remainingMillis = deadline.remainingMillis()
                if (remainingMillis <= 0L) {
                    null
                } else {
                    withTimeoutOrNull(remainingMillis) {
                        val upstreamOutcome = resolveUpstreamQuery(dnsPayload, query, domain, dnsState, deadline, request)
                        val response = upstreamOutcome?.response ?: return@withTimeoutOrNull null
                        val validated = upstreamOutcome.validatedResponse?.takeIf { it.wire === response }
                            ?: DnsMessageValidator.validateResponseForCache(response, query)
                            ?: return@withTimeoutOrNull null
                        if (!putCacheIfCurrentState(dnsState, queryKey, validated)) return@withTimeoutOrNull null
                        val acceptedResponse = validated.wire.takeIf {
                            deadline.remainingMillis() > 0L && isCurrentDnsState(dnsState)
                        }
                        if (acceptedResponse != null) {
                            val transport = upstreamOutcome.transport.diagnosticStatus()
                            if (transport != null) {
                                val authenticatedData = (acceptedResponse[3].toInt() and 0x20) != 0
                                DnsLogRuntime.recordUpstreamDnssec(request, transport, authenticatedData)
                            }
                        }
                        acceptedResponse
                    }
                }
            } catch (exception: CancellationException) {
                throw exception
            } catch (exception: Exception) {
                logError(TAG, "DNS resolution leader failed", exception)
                null
            }.also { queryAdmission.completeLeader(lease, it) }
        } else {
            val queueWaitStartedNanos = System.nanoTime()
            try {
                val remainingMillis = deadline.remainingMillis()
                if (remainingMillis <= 0L) null else withTimeoutOrNull(remainingMillis) { lease.result.await() }
            } finally {
                DnsLogRuntime.recordCoalescedWait(request, System.nanoTime() - queueWaitStartedNanos)
            }
        }

        if (sharedResponse != null) {
            if (!sendResolvedResponseIfCurrent(dnsPacket, dnsState, sharedResponse, responseWriter)) {
                sendServFailResponse(dnsPacket, responseWriter)
                return DnsClientTerminalOutcome.FAILED
            }
            DnsLogRuntime.addDnsQueryLog {
                getString(R.string.vpn_query_answered, DnsLogFormatting.transactionId(dnsPayload), domain, sharedResponse.size)
            }
            return DnsClientTerminalOutcome.RESOLVED
        } else {
            sendServFailResponse(dnsPacket, responseWriter)
            if (DnsLogRuntime.isUiForeground || backgroundFailureLogLimiter.tryAcquire()) {
                DnsLogRuntime.addDnsQueryLog(important = true) {
                    getString(R.string.vpn_query_failed, DnsLogFormatting.transactionId(dnsPayload), domain)
                }
            }
            return DnsClientTerminalOutcome.FAILED
        }
    }

    private fun resolverDisplayName(server: DnsServer): String =
        if (server.resolverMode == DnsResolverMode.SYSTEM) getString(R.string.resolver_system_dns)
        else "${server.name} (${server.primaryIp})"

    private fun udpEndpoints(server: DnsServer, port: Int): List<DnsUdpUpstreamEndpoint> =
        listOfNotNull(server.primaryIp, server.secondaryIp).map { address ->
            val literal = IpAddressLiteral.parse(address) ?: return emptyList()
            val ip = literal.toInetAddress()
            // Only VPN network recovery's loopback fixture listens on 15353. Its Wi-Fi recovery tests use real DNS.
            val targetPort = if (BuildConfig.BUILD_TYPE == "vpnNetworkRecoveryTest" && !ip.isLoopbackAddress) 53 else port
            DnsUdpUpstreamEndpoint(ip, targetPort)
        }

    private suspend fun resolveUpstreamQuery(
        dnsPayload: ByteArray,
        query: ParsedDnsQuery,
        domain: String,
        dnsState: DnsStateSnapshot,
        deadline: DnsRequestDeadline,
        request: DnsDiagnosticMetrics.Request
    ): DnsResolutionOutcome? {
        val usesSystemDns = dnsState.server.resolverMode == DnsResolverMode.SYSTEM
        val outcome = upstreamResolver.resolve(query, dnsState, deadline, request)

        if (!isCurrentDnsState(dnsState)) return null
        when (outcome.transport) {
            DnsTransport.ENCRYPTED_HTTPS -> dnsTransportStatusFlow.value = DnsTransportStatus.ENCRYPTED_HTTPS
            DnsTransport.PLAINTEXT_UDP -> dnsTransportStatusFlow.value = DnsTransportStatus.PLAINTEXT_UDP
            DnsTransport.PLAINTEXT_TCP -> dnsTransportStatusFlow.value = DnsTransportStatus.PLAINTEXT_TCP
            DnsTransport.SYSTEM -> dnsTransportStatusFlow.value = DnsTransportStatus.SYSTEM
            DnsTransport.UNAVAILABLE -> {
                dnsTransportStatusFlow.value = when {
                    usesSystemDns -> DnsTransportStatus.UNAVAILABLE_SYSTEM
                    dnsState.server.allowPlaintextFallback -> DnsTransportStatus.UNAVAILABLE_FALLBACK
                    else -> DnsTransportStatus.UNAVAILABLE_STRICT
                }
            }
        }
        val logDecision = successfulTransportLogPolicy.recordSuccessfulResolution(
            transport = outcome.transport,
            resolverId = dnsState.server.id,
            isForeground = DnsLogRuntime.isUiForeground
        )
        val successMessage = when (logDecision) {
            BackgroundDnsLogPolicy.Decision.None -> null
            BackgroundDnsLogPolicy.Decision.Detail -> {
                when (outcome.transport) {
                    DnsTransport.ENCRYPTED_HTTPS ->
                        getString(R.string.vpn_log_doh, DnsLogFormatting.transactionId(dnsPayload), domain)
                    DnsTransport.PLAINTEXT_UDP -> if (dnsState.dohEndpoints.isEmpty()) {
                        getString(R.string.vpn_log_udp_plaintext, DnsLogFormatting.transactionId(dnsPayload), domain)
                    } else {
                        getString(R.string.vpn_log_udp_fallback, DnsLogFormatting.transactionId(dnsPayload), domain)
                    }
                    DnsTransport.PLAINTEXT_TCP ->
                        getString(R.string.vpn_log_tcp_plaintext, DnsLogFormatting.transactionId(dnsPayload), domain)
                    DnsTransport.SYSTEM ->
                        getString(R.string.vpn_log_system_dns, DnsLogFormatting.transactionId(dnsPayload), domain)
                    DnsTransport.UNAVAILABLE -> error("Unavailable outcomes are not successful resolution logs")
                }
            }
            is BackgroundDnsLogPolicy.Decision.Summary -> {
                val summary = logDecision.summary
                val transport = when (summary.latestTransport) {
                    DnsTransport.ENCRYPTED_HTTPS -> getString(R.string.vpn_transport_doh)
                    DnsTransport.PLAINTEXT_UDP -> getString(R.string.vpn_transport_udp)
                    DnsTransport.PLAINTEXT_TCP -> getString(R.string.vpn_transport_tcp)
                    DnsTransport.SYSTEM -> getString(R.string.resolver_system_dns)
                    DnsTransport.UNAVAILABLE -> error("Unavailable outcomes cannot produce a success summary")
                }
                getString(R.string.vpn_transport_summary, summary.coalescedEventCount, summary.latestResolverId, transport)
            }
        }
        if (successMessage != null) addLog(successMessage)
        if (outcome.response == null || deadline.remainingMillis() <= 0L || !isCurrentDnsState(dnsState)) return null
        return outcome
    }

    private suspend fun handleTunnelEnded(command: LifecycleCommand.TunnelEnded) {
        if (!isCurrentTunnelEnded(
                endedGeneration = command.generation,
                currentGeneration = tunnelGeneration,
                endedDescriptor = command.descriptor,
                currentDescriptor = vpnInterface,
                lifecycleState = lifecycleStateFlow.value
            )
        ) return

        addLog(command.failure ?: "VPN tunnel stopped unexpectedly")
        stopVpn(finalState = VpnLifecycleState.FAILED)
    }

    private fun updateLifecycleState(state: VpnLifecycleState) {
        synchronized(dnsStateLock) {
            lifecycleStateFlow.value = state
            isVpnRunning = state.isRunning
            if (state != VpnLifecycleState.RUNNING) setBlockingPauseLocked(null)
        }
        refreshAlwaysOnVpnStatus()
    }

    private fun enterForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(VPN_NOTIFICATION_ID, notification, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(VPN_NOTIFICATION_ID, notification)
        }
    }

    private fun stopSelfIfIdle(startId: Int) {
        synchronized(lifecycleDispatchLock) {
            val eligibleStartId = lifecycleCommandTracker.requestIdleStop(
                startId,
                lifecycleStateFlow.value
            ) ?: return
            stopService(Intent(this, VpnRecoveryService::class.java))
            stopSelfResult(eligibleStartId)
        }
    }

    private fun createNotification(state: VpnLifecycleState): Notification {
        val running = state == VpnLifecycleState.RUNNING
        val paused = running && _blockingPauseUntilElapsedRealtimeFlow.value?.let { it > SystemClock.elapsedRealtime() } == true
        val connectivity = if (running && !paused && networkCallbackRegistration != null) {
            underlyingNetworkReducer.snapshot().connectivity
        } else null
        return createVpnNotification(this, vpnNotificationText(state, paused, connectivity))
    }

    // Destruction cannot suspend; the cancelled session closes its PFD on completion.
    private fun closeTunnelResources() {
        unregisterUnderlyingNetworkCallback()
        rulePolicyStatusFlow.value = RulePolicyStatus.NotLoaded
        val finalState = lifecycleStateFlow.value.stateAfterServiceDestroy()
        if (finalState != VpnLifecycleState.FAILED) {
            updateLifecycleState(VpnLifecycleState.STOPPING)
        }
        cancelTunnelSession()
        updateLifecycleState(finalState)
        synchronized(dnsStateLock) { clearDnsStateLocked() }
        if (finalState != VpnLifecycleState.FAILED) {
            _addressConflictMessageResourceFlow.value = null
        }
    }

    private fun cancelTunnelSession(): Job? {
        tunnelGeneration++
        val tcp = synchronized(tcpRuntimeLock) { tcpRuntime }
        tcp?.requestStop()
        val descriptor = vpnInterface
        val sessionJob = tunnelParentJob
        val inputOwner = tunnelInputOwner
        vpnInterface = null
        if (descriptor != null) testHooks.recordVpnTunnelChange()
        tunnelParentJob = null
        tunnelScope = null
        tunnelInputOwner = null
        sessionJob?.cancel()
        // Channel close signals a pending read on API 26; raw PFD close does not.
        runCatching { inputOwner?.stop() }
            .onFailure { logError(TAG, "Error waking tunnel input during shutdown", it) }
        if (sessionJob == null) {
            runCatching { descriptor?.close() }
                .onFailure { logError(TAG, "Error closing inactive tunnel descriptor", it) }
        }
        return sessionJob
    }

    private suspend fun restartTunnel(requestGeneration: Long) {
        if (!isCurrentStartRequest(requestGeneration)) return
        addLog(getString(R.string.vpn_restarting_log))
        stopVpn()
        startVpn(requestGeneration)
    }

    private suspend fun stopForAddressConflict(conflict: VpnAddressConflict) {
        val messageResource = when (conflict) {
            VpnAddressConflict.IPV4 -> R.string.vpn_ipv4_address_conflict
            VpnAddressConflict.IPV6 -> R.string.vpn_ipv6_address_conflict
        }
        _addressConflictMessageResourceFlow.value = messageResource
        stopVpn(VpnLifecycleState.FAILED)
        addLog(getString(R.string.vpn_protection_error_log, getString(messageResource)))
    }

    private suspend fun stopVpn(finalState: VpnLifecycleState = VpnLifecycleState.STOPPED) {
        stopService(Intent(this, VpnRecoveryService::class.java))
        unregisterUnderlyingNetworkCallback()
        rulePolicyStatusFlow.value = RulePolicyStatus.NotLoaded
        addLog(getString(R.string.vpn_stopping_log))
        if (lifecycleStateFlow.value != VpnLifecycleState.STOPPED) {
            updateLifecycleState(VpnLifecycleState.STOPPING)
            val notification = createNotification(VpnLifecycleState.STOPPING)
            (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager)
                .notify(VPN_NOTIFICATION_ID, notification)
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

        updateLifecycleState(finalState)
        synchronized(dnsStateLock) { clearDnsStateLocked() }
        if (finalState == VpnLifecycleState.STOPPED) {
            _addressConflictMessageResourceFlow.value = null
        }
        Log.i(TAG, "VPN stopped completely")
    }
}
