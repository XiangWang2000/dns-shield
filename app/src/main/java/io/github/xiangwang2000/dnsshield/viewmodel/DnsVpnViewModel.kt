package io.github.xiangwang2000.dnsshield.viewmodel

import android.app.Application
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.blocking.PublicSuffixResolverOwner
import io.github.xiangwang2000.dnsshield.data.AppDatabase
import io.github.xiangwang2000.dnsshield.data.DnsBackupRepository
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.service.DnsVpnService
import io.github.xiangwang2000.dnsshield.service.VpnToggleAction
import io.github.xiangwang2000.dnsshield.logError
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.launch

class DnsVpnViewModel(private val application: Application) : AndroidViewModel(application) {

    private val db = AppDatabase.getDatabase(application)
    private val dnsDao = db.dnsDao()
    private val sharedPrefs = application.getSharedPreferences("dns_shield_prefs", Context.MODE_PRIVATE)
    private val publicSuffixResolverOwner = lazy {
        PublicSuffixResolverOwner.fromAssets(application.assets)
    }
    internal val backupController by lazy {
        DnsBackupController(
            application.contentResolver,
            DnsBackupRepository(dnsDao, publicSuffixResolverOwner.value::resolverOrNull),
            viewModelScope,
            ::requestDomainPolicyReload
        )
    }

    internal val localBlocklists by lazy {
        LocalBlocklistController(
            application.contentResolver,
            db.localBlocklistDao(),
            viewModelScope,
            defaultName = { application.getString(R.string.local_blocklist_default_name) }
        )
    }

    private val _vpnLifecycleState = MutableStateFlow(DnsVpnService.lifecycleStateFlow.value)
    private val _networkConnectivity =
        MutableStateFlow(DnsVpnService.underlyingNetworkConnectivityFlow.value)
    private val _alwaysOnVpnEnabled = MutableStateFlow(DnsVpnService.alwaysOnVpnEnabledFlow.value)
    val vpnLifecycleState = _vpnLifecycleState.asStateFlow()

    private val _diagnostics = MutableStateFlow(DnsVpnService.diagnosticsFlow.value)

    private val _activeDns = MutableStateFlow(DnsVpnService.activeDnsFlow.value)
    val activeDns = _activeDns.asStateFlow()

    private val _dnsTransportStatus = MutableStateFlow(DnsVpnService.dnsTransportStatusFlow.value)

    private val _liveLogs = MutableStateFlow<List<String>>(DnsVpnService.liveLogsFlow.value)
    val liveLogs = _liveLogs.asStateFlow()

    private val _rulePolicyStatus = MutableStateFlow(DnsVpnService.rulePolicyStatusFlow.value)
    private val _infoCardVisible = MutableStateFlow(sharedPrefs.getBoolean("info_card_visible", true))

    private val _alwaysOnVpnReminderAcknowledged = MutableStateFlow(
        sharedPrefs.getBoolean("always_on_vpn_reminder_acknowledged", false)
    )

    private fun addLog(message: String) {
        DnsVpnService.addLog(message)
    }

    private val resolverSettingsController = DnsResolverSettingsController(
        application = application,
        db = db,
        dnsDao = dnsDao,
        scope = viewModelScope,
        addLog = ::addLog
    )
    private val _resolverNotice = resolverSettingsController.resolverNotice
    val dnsServers = resolverSettingsController.dnsServers
    val activeDnsServer = resolverSettingsController.activeDnsServer

    private val vpnMetricsStateFlow: Flow<VpnMetricsState> = combine(
        _diagnostics,
        _liveLogs
    ) { diagnostics, logs ->
        VpnMetricsState(diagnostics, logs)
    }

    private val vpnStatusAndDnsStateFlow: Flow<VpnStatusAndDnsState> = combine(
        _vpnLifecycleState,
        _activeDns,
        _dnsTransportStatus,
        dnsServers,
        activeDnsServer
    ) { lifecycleState, activeDns, transportStatus, servers, activeServer ->
        VpnStatusAndDnsState(lifecycleState, activeDns, transportStatus, servers, activeServer)
    }.combine(_networkConnectivity) { status, networkConnectivity ->
        status.copy(networkConnectivity = networkConnectivity)
    }

    internal var resolverCommandOperations: ResolverCommandOperations
        get() = resolverSettingsController.resolverCommandOperations
        set(value) { resolverSettingsController.resolverCommandOperations = value }
    internal var resolverCommandWaiterScope: CoroutineScope
        get() = resolverSettingsController.resolverCommandWaiterScope
        set(value) { resolverSettingsController.resolverCommandWaiterScope = value }

    fun dismissResolverNotice() = resolverSettingsController.dismissResolverNotice()
    private val domainRulesController = DomainRulesController(
        application = application,
        dnsDao = dnsDao,
        publicSuffixResolverOwner = publicSuffixResolverOwner,
        infoCardVisible = _infoCardVisible,
        scope = viewModelScope,
        addLog = ::addLog
    )
    private val installedAppsController = InstalledAppsController(
        application = application,
        dnsDao = dnsDao,
        scope = viewModelScope,
        lifecycleState = _vpnLifecycleState,
        addLog = ::addLog
    )
    val searchQuery = installedAppsController.searchQuery
    val filteredApps = installedAppsController.filteredApps
    val vpnSettingsModified = installedAppsController.vpnSettingsModified
    internal var installedAppsLoader: suspend () -> List<AppInfo>
        get() = installedAppsController.installedAppsLoader
        set(value) { installedAppsController.installedAppsLoader = value }
    private val domainRulesAndEventsStateFlow = domainRulesController.state

    private val baseUiState: Flow<DnsShieldUiState> = combine(
        vpnMetricsStateFlow,
        vpnStatusAndDnsStateFlow,
        installedAppsController.state,
        domainRulesAndEventsStateFlow,
        vpnSettingsModified
    ) { metrics, statusDns, appList, ruleState, settingsModified ->
        DnsShieldUiState(
            isRunning = statusDns.isRunning,
            vpnLifecycleState = statusDns.lifecycleState,
            diagnostics = metrics.diagnostics,
            activeDns = statusDns.activeDns,
            dnsTransportStatus = statusDns.dnsTransportStatus,
            logs = metrics.logs,
            userDomainRules = ruleState.rules,
            domainRuleSearchQuery = ruleState.searchQuery,
            blockedEvents = ruleState.blockedEvents,
            dnsServers = statusDns.dnsServers,
            activeDnsServer = statusDns.activeDnsServer,
            networkConnectivity = statusDns.networkConnectivity,
            appSearchQuery = appList.searchQuery,
            filteredApps = appList.filteredApps,
            isLoadingApps = appList.isLoadingApps,
            appLoadError = appList.appLoadError,
            vpnSettingsModified = settingsModified,
            infoCardVisible = ruleState.infoCardVisible
        )
    }

    val uiState: StateFlow<DnsShieldUiState> = combine(
        baseUiState,
        _rulePolicyStatus,
        _resolverNotice,
        _alwaysOnVpnEnabled,
        _alwaysOnVpnReminderAcknowledged
    ) { state, rulePolicyStatus, resolverNotice, alwaysOnVpnEnabled, reminderAcknowledged ->
        state.copy(
            rulePolicyStatus = rulePolicyStatus,
            resolverNotice = resolverNotice,
            alwaysOnVpnEnabled = alwaysOnVpnEnabled,
            alwaysOnVpnReminderAcknowledged = reminderAcknowledged
        )
    }.combine(DnsVpnService.blockingPauseUntilElapsedRealtimeFlow) { state, pauseUntil ->
        state.copy(blockingPauseUntilElapsedRealtimeMillis = pauseUntil)
    }.combine(DnsVpnService.addressConflictMessageResourceFlow) { state, messageResource ->
        state.copy(addressConflictMessageResource = messageResource)
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = DnsShieldUiState(
            isRunning = _vpnLifecycleState.value.isRunning,
            vpnLifecycleState = _vpnLifecycleState.value,
            diagnostics = _diagnostics.value,
            activeDns = _activeDns.value,
            dnsTransportStatus = _dnsTransportStatus.value,
            logs = _liveLogs.value,
            userDomainRules = domainRulesController.userDomainRules.value,
            domainRuleSearchQuery = domainRulesController.searchQuery.value,
            blockedEvents = domainRulesController.blockedEvents.value,
            dnsServers = emptyList(),
            activeDnsServer = null,
            appSearchQuery = installedAppsController.searchQuery.value,
            filteredApps = emptyList(),
            vpnSettingsModified = installedAppsController.vpnSettingsModified.value,
            infoCardVisible = _infoCardVisible.value,
            rulePolicyStatus = _rulePolicyStatus.value,
            resolverNotice = _resolverNotice.value,
            networkConnectivity = _networkConnectivity.value,
            alwaysOnVpnEnabled = _alwaysOnVpnEnabled.value,
            alwaysOnVpnReminderAcknowledged = _alwaysOnVpnReminderAcknowledged.value,
            blockingPauseUntilElapsedRealtimeMillis = DnsVpnService.blockingPauseUntilElapsedRealtimeFlow.value,
            addressConflictMessageResource = DnsVpnService.addressConflictMessageResourceFlow.value
        )
    )

    fun acknowledgeAlwaysOnVpnReminder() {
        _alwaysOnVpnReminderAcknowledged.value = true
        viewModelScope.launch(Dispatchers.IO) {
            sharedPrefs.edit { putBoolean("always_on_vpn_reminder_acknowledged", true) }
        }
    }

    fun setInfoCardVisible(visible: Boolean) {
        _infoCardVisible.value = visible
        viewModelScope.launch(Dispatchers.IO) {
            sharedPrefs.edit { putBoolean("info_card_visible", visible) }
        }
    }

    fun setDomainRuleSearchQuery(query: String) = domainRulesController.setDomainRuleSearchQuery(query)

    suspend fun saveDomainRule(
        input: String,
        action: DomainRuleAction,
        includeSubdomains: Boolean,
        expectedRevision: String? = null
    ): DomainRuleSaveResult =
        domainRulesController.saveDomainRule(input, action, includeSubdomains, expectedRevision)

    suspend fun deleteDomainRule(rule: UserDomainRuleEntity) = domainRulesController.deleteDomainRule(rule)

    suspend fun allowBlockedDomain(domain: String): DomainRuleUndoToken =
        domainRulesController.allowBlockedDomain(domain)

    suspend fun undoDomainRule(token: DomainRuleUndoToken): Boolean = domainRulesController.undoDomainRule(token)

    private fun requestDomainPolicyReload() = domainRulesController.requestDomainPolicyReload()
    private fun <T> collectServiceFlow(
        source: StateFlow<T>,
        target: MutableStateFlow<T>
    ) {
        viewModelScope.launch {
            source.collect { target.value = it }
        }
    }

    init {
        // Direct, high-speed StateFlow collections across the same process using clean helper method
        collectServiceFlow(DnsVpnService.lifecycleStateFlow, _vpnLifecycleState)
        collectServiceFlow(DnsVpnService.underlyingNetworkConnectivityFlow, _networkConnectivity)
        collectServiceFlow(DnsVpnService.alwaysOnVpnEnabledFlow, _alwaysOnVpnEnabled)
        collectServiceFlow(DnsVpnService.diagnosticsFlow, _diagnostics)
        collectServiceFlow(DnsVpnService.activeDnsFlow, _activeDns)
        collectServiceFlow(DnsVpnService.dnsTransportStatusFlow, _dnsTransportStatus)
        collectServiceFlow(DnsVpnService.liveLogsFlow, _liveLogs)
        collectServiceFlow(DnsVpnService.rulePolicyStatusFlow, _rulePolicyStatus)

    }

    fun setSearchQuery(query: String) = installedAppsController.setSearchQuery(query)

    fun refreshInstalledAppsIfNeeded() = installedAppsController.refreshInstalledAppsIfNeeded()

    fun refreshInstalledApps() = installedAppsController.refreshInstalledApps()

    fun toggleAppBypass(packageName: String, appName: String, shouldBypass: Boolean) =
        installedAppsController.toggleAppBypass(packageName, appName, shouldBypass)

    fun selectDnsServer(serverId: Int) = resolverSettingsController.selectDnsServer(serverId)

    fun setPlaintextFallback(server: DnsServer, allow: Boolean) =
        resolverSettingsController.setPlaintextFallback(server, allow)

    suspend fun addCustomDnsServer(
        name: String,
        primaryIp: String,
        secondaryIp: String?,
        allowPlaintextFallback: Boolean,
        primaryDohUrl: String? = null,
        primaryDohBootstrapIps: String? = null,
        secondaryDohUrl: String? = null,
        secondaryDohBootstrapIps: String? = null
    ): String? = addCustomDnsServer(
        CustomDnsServerInput(
            name = name,
            primaryIp = primaryIp,
            secondaryIp = secondaryIp,
            allowPlaintextFallback = allowPlaintextFallback,
            primaryDohUrl = primaryDohUrl,
            primaryDohBootstrapIps = primaryDohBootstrapIps,
            secondaryDohUrl = secondaryDohUrl,
            secondaryDohBootstrapIps = secondaryDohBootstrapIps
        )
    )

    internal suspend fun addCustomDnsServer(input: CustomDnsServerInput): String? =
        resolverSettingsController.addCustomDnsServer(input)

    fun deleteDnsServer(server: DnsServer) = resolverSettingsController.deleteDnsServer(server)

    internal fun startVpn(context: Context) {
        if (DnsVpnService.lifecycleStateFlow.value.canStart) {
            requestVpnAction(context, VpnToggleAction.START)
        }
    }

    fun toggleBlockingPause() {
        DnsVpnService.requestToggleBlockingPause()
    }

    fun toggleVpn(context: Context) {
        requestVpnAction(context, _vpnLifecycleState.value.toggleAction())
    }

    private fun requestVpnAction(context: Context, requestedAction: VpnToggleAction) {
        try {
            when (requestedAction) {
                VpnToggleAction.NONE -> return
                VpnToggleAction.STOP -> {
                    addLog(application.getString(R.string.vpn_stop_requested_log))
                    val intent = Intent(context, DnsVpnService::class.java).apply {
                        action = DnsVpnService.ACTION_STOP
                    }
                    context.startService(intent)
                }
                VpnToggleAction.START -> {
                    val intent = Intent(context, DnsVpnService::class.java).apply {
                        action = DnsVpnService.ACTION_START
                    }
                    ContextCompat.startForegroundService(context, intent)
                }
            }
        } catch (e: Exception) {
            logError("DnsVpnViewModel", "Failed to start/stop VPN service", e)
            addLog(application.getString(R.string.vpn_toggle_failed_log, e.localizedMessage.orEmpty()))
        }
    }

    fun restartVpn(context: Context) {
        viewModelScope.launch {
            try {
                // Directly send non-destructive RESTART action to the service
                val restartIntent = Intent(context, DnsVpnService::class.java).apply {
                    action = DnsVpnService.ACTION_RESTART
                }
                ContextCompat.startForegroundService(context, restartIntent)
            } catch (e: Exception) {
                logError("DnsVpnViewModel", "Failed to restart VPN", e)
                addLog(application.getString(R.string.vpn_restart_failed_log, e.message.orEmpty()))
            }
        }
    }

    fun clearVpnLogs() {
        DnsVpnService.clearLogs()
    }
}
