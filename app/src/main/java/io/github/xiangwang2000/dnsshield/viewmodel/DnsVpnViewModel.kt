package io.github.xiangwang2000.dnsshield.viewmodel

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import androidx.room.withTransaction
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.blocking.DomainNameNormalizer
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.blocking.PublicSuffixResolverOwner
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleValidation
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleValidator
import io.github.xiangwang2000.dnsshield.data.AppDatabase
import io.github.xiangwang2000.dnsshield.data.DnsBackupRepository
import io.github.xiangwang2000.dnsshield.data.BypassedApp
import io.github.xiangwang2000.dnsshield.data.DnsResolverIndex
import io.github.xiangwang2000.dnsshield.data.DnsResolverMode
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.service.DnsDiagnosticsSnapshot
import io.github.xiangwang2000.dnsshield.service.DnsTransportStatus
import io.github.xiangwang2000.dnsshield.blocking.RulePolicyStatus
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.service.DnsDecisionEvent
import io.github.xiangwang2000.dnsshield.service.DnsVpnService
import io.github.xiangwang2000.dnsshield.service.DohEndpointConfiguration
import io.github.xiangwang2000.dnsshield.service.IpAddressLiteral
import io.github.xiangwang2000.dnsshield.service.ResolverCommandRuntime
import io.github.xiangwang2000.dnsshield.service.VpnLifecycleState
import io.github.xiangwang2000.dnsshield.service.VpnToggleAction
import io.github.xiangwang2000.dnsshield.service.UnderlyingNetworkConnectivity
import io.github.xiangwang2000.dnsshield.logError
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class AppInfo(
    val packageName: String,
    val appName: String,
    val isBypassed: Boolean
)

data class DnsShieldUiState(
    val isRunning: Boolean = false,
    val vpnLifecycleState: VpnLifecycleState = VpnLifecycleState.STOPPED,
    val diagnostics: DnsDiagnosticsSnapshot = DnsDiagnosticsSnapshot(),
    val activeDns: String = "None",
    val dnsTransportStatus: DnsTransportStatus = DnsTransportStatus.IDLE,
    val logs: List<String> = emptyList(),
    val userDomainRules: List<UserDomainRuleEntity> = emptyList(),
    val domainRuleSearchQuery: String = "",
    val blockedEvents: List<DnsDecisionEvent> = emptyList(),
    val dnsServers: List<DnsServer> = emptyList(),
    val activeDnsServer: DnsServer? = null,
    val appSearchQuery: String = "",
    val filteredApps: List<AppInfo> = emptyList(),
    val isLoadingApps: Boolean = false,
    val vpnSettingsModified: Boolean = false,
    val infoCardVisible: Boolean = true,
    val rulePolicyStatus: RulePolicyStatus = RulePolicyStatus(),
    val resolverNotice: String? = null,
    val networkConnectivity: UnderlyingNetworkConnectivity = UnderlyingNetworkConnectivity.UNKNOWN,
    val appLoadError: String? = null,
    val alwaysOnVpnEnabled: Boolean? = null,
    val alwaysOnVpnReminderAcknowledged: Boolean = false,
    val blockingPauseUntilElapsedRealtimeMillis: Long? = null,
    val addressConflictMessageResource: Int? = null
) {
    val queryCount: Long get() = diagnostics.received
    val blockedAds: Long get() = diagnostics.blocked
    val shouldShowAlwaysOnVpnReminder: Boolean
        get() = vpnLifecycleState == VpnLifecycleState.RUNNING &&
            alwaysOnVpnEnabled == false && !alwaysOnVpnReminderAcknowledged
}

data class VpnMetricsState(
    val diagnostics: DnsDiagnosticsSnapshot,
    val logs: List<String>
)

data class VpnStatusAndDnsState(
    val lifecycleState: VpnLifecycleState,
    val activeDns: String,
    val dnsTransportStatus: DnsTransportStatus,
    val dnsServers: List<DnsServer>,
    val activeDnsServer: DnsServer?,
    val networkConnectivity: UnderlyingNetworkConnectivity = UnderlyingNetworkConnectivity.UNKNOWN
) {
    val isRunning: Boolean get() = lifecycleState.isRunning
}

private enum class AppLoadStatus { IDLE, LOADING, FAILED }

data class AppListState(
    val searchQuery: String,
    val filteredApps: List<AppInfo>,
    val isLoadingApps: Boolean,
    val appLoadError: String?
)

data class DomainRulesAndEventsState(
    val rules: List<UserDomainRuleEntity>,
    val searchQuery: String,
    val blockedEvents: List<DnsDecisionEvent>,
    val infoCardVisible: Boolean
)

data class DomainRuleUndoToken(
    val domain: String,
    val includeSubdomains: Boolean,
    val expectedRevision: String,
    val previous: UserDomainRuleEntity?
)

sealed interface DomainRuleSaveResult {
    data object Saved : DomainRuleSaveResult
    data class Conflict(val existingRule: UserDomainRuleEntity?) : DomainRuleSaveResult
    data class ValidationError(val message: String) : DomainRuleSaveResult
}

object AppIconCache {
    private val cache = android.util.LruCache<String, Drawable>(128)

    fun get(packageName: String): Drawable? {
        synchronized(this) {
            return cache.get(packageName)
        }
    }

    fun put(packageName: String, drawable: Drawable) {
        synchronized(this) {
            cache.put(packageName, drawable)
        }
    }

    fun clear() {
        synchronized(this) {
            cache.evictAll()
        }
    }
}

class DnsVpnViewModel(private val application: Application) : AndroidViewModel(application) {

    private val db = AppDatabase.getDatabase(application)
    private val dnsDao = db.dnsDao()
    private val resolverCommandCoordinator = ResolverCommandRuntime.coordinator
    internal var resolverCommandOperations = ResolverCommandOperations(
        setActiveDnsServer = dnsDao::setActiveDnsServer,
        getActiveDnsServer = dnsDao::getActiveDnsServer,
        updatePlaintextFallback = dnsDao::updatePlaintextFallback,
        deleteDnsServerSafely = dnsDao::deleteDnsServerSafely,
        dispatch = ::sendResolverUpdate
    )
    internal var resolverCommandWaiterScope: CoroutineScope = viewModelScope
    private val sharedPrefs = application.getSharedPreferences("dns_shield_prefs", Context.MODE_PRIVATE)
    private val publicSuffixResolverOwner by lazy {
        PublicSuffixResolverOwner.fromAssets(application.assets)
    }
    internal val backupController by lazy {
        DnsBackupController(
            application.contentResolver,
            DnsBackupRepository(dnsDao, publicSuffixResolverOwner::resolverOrNull),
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

    private val _blockedEvents = MutableStateFlow(DnsVpnService.liveDecisionEventsFlow.value)
    private val _domainRuleSearchQuery = MutableStateFlow("")

    private val userDomainRules = dnsDao.getUserDomainRulesFlow().stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )
    private val _rulePolicyStatus = MutableStateFlow(DnsVpnService.rulePolicyStatusFlow.value)
    private val _resolverNotice = MutableStateFlow<String?>(null)
    private val resolverNoticeLock = Any()
    private var latestResolverNoticeCommand = 0L
    private val _bypassedApps = MutableStateFlow<List<BypassedApp>?>(null)

    private val _infoCardVisible = MutableStateFlow(sharedPrefs.getBoolean("info_card_visible", true))
    private val _alwaysOnVpnReminderAcknowledged = MutableStateFlow(
        sharedPrefs.getBoolean("always_on_vpn_reminder_acknowledged", false)
    )

    private fun addLog(message: String) {
        DnsVpnService.addLog(message)
    }

    private fun beginResolverCommandNotice(): Long = synchronized(resolverNoticeLock) {
        ++latestResolverNoticeCommand
    }

    private fun publishResolverNotice(commandId: Long, message: String?) {
        synchronized(resolverNoticeLock) {
            if (commandId == latestResolverNoticeCommand) {
                _resolverNotice.value = message
            }
        }
    }

    fun dismissResolverNotice() {
        synchronized(resolverNoticeLock) {
            ++latestResolverNoticeCommand
            _resolverNotice.value = null
        }
    }

    private fun showResolverCommandMessage(
        message: String,
        commandId: Long
    ) {
        addLog(message)
        publishResolverNotice(commandId, message)
    }

    private fun reportResolverCommandFailure(
        operation: String,
        exception: Exception,
        message: String,
        commandId: Long
    ) {
        logError("DnsVpnViewModel", operation, exception)
        showResolverCommandMessage(message, commandId)
    }

    // DNS Servers list
    val dnsServers = dnsDao.getDnsServersFlow().stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    // Current active DNS server configuration in DB
    val activeDnsServer = dnsDao.getActiveDnsServerFlow().stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = null
    )

    // Exempt list search queries
    private val _searchQuery = MutableStateFlow("")
    val searchQuery = _searchQuery.asStateFlow()

    private val _appLoadStatus = MutableStateFlow(AppLoadStatus.IDLE)

    // Raw list of installed apps
    private val _installedApps = MutableStateFlow<List<AppInfo>>(emptyList())
    private val _appInventoryRevision = MutableStateFlow(0)
    private val pendingBypassedAppSnapshot = combine(
        _vpnLifecycleState,
        _bypassedApps,
        DnsVpnService.appliedBypassedAppPackageNamesFlow,
        _appInventoryRevision
    ) { lifecycleState, savedBypassedApps, appliedBypassedApps, _ ->
        val shouldShowApplyPrompt = lifecycleState == VpnLifecycleState.RUNNING ||
            lifecycleState == VpnLifecycleState.FAILED
        if (shouldShowApplyPrompt && savedBypassedApps != null) {
            savedBypassedApps.mapTo(mutableSetOf()) { it.packageName } to appliedBypassedApps
        } else {
            null
        }
    }
    val vpnSettingsModified = pendingBypassedAppSnapshot.map { snapshot ->
        if (snapshot == null) {
            false
        } else {
            withContext(Dispatchers.IO) {
                val packageManager = getApplication<Application>().packageManager
                val (saved, applied) = snapshot
                hasVisibleBypassChange(saved, applied) { isPackageInstalled(it, packageManager) }
            }
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), false)

    private val installedAppsWithExclusions = combine(_installedApps, _bypassedApps, ::applyBypassState)

    val filteredApps = combine(installedAppsWithExclusions, _searchQuery, ::filterApps).stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    internal var installedAppsLoader: suspend () -> List<AppInfo> = {
        withContext(Dispatchers.IO) {
            getInstalledLauncherApps().sortedBy { it.appName.lowercase() }
        }
    }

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

    private val appListStateFlow: Flow<AppListState> = combine(
        _searchQuery,
        filteredApps,
        _appLoadStatus
    ) { query, apps, status ->
        val error = if (status == AppLoadStatus.FAILED) {
            application.getString(R.string.excluded_apps_load_error)
        } else {
            null
        }
        AppListState(query, apps, status == AppLoadStatus.LOADING, error)
    }

    private val domainRulesAndEventsStateFlow: Flow<DomainRulesAndEventsState> = combine(
        userDomainRules,
        _domainRuleSearchQuery,
        _blockedEvents,
        _infoCardVisible
    ) { rules, query, events, infoVisible ->
        DomainRulesAndEventsState(rules, query, events, infoVisible)
    }

    private val baseUiState: Flow<DnsShieldUiState> = combine(
        vpnMetricsStateFlow,
        vpnStatusAndDnsStateFlow,
        appListStateFlow,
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
            userDomainRules = userDomainRules.value,
            domainRuleSearchQuery = _domainRuleSearchQuery.value,
            blockedEvents = _blockedEvents.value,
            dnsServers = emptyList(),
            activeDnsServer = null,
            appSearchQuery = _searchQuery.value,
            filteredApps = emptyList(),
            vpnSettingsModified = vpnSettingsModified.value,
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

    fun setDomainRuleSearchQuery(query: String) {
        _domainRuleSearchQuery.value = query
    }

    suspend fun saveDomainRule(
        input: String,
        action: DomainRuleAction,
        includeSubdomains: Boolean,
        expectedRevision: String? = null
    ): DomainRuleSaveResult = withContext(Dispatchers.IO) {
        val resolver = if (includeSubdomains) {
            publicSuffixResolverOwner.resolverOrNull()
        } else {
            null
        }
        val rule = when (
            val validation = UserDomainRuleValidator.validate(
                domain = input,
                action = action,
                includeSubdomains = includeSubdomains,
                resolver = resolver
            )
        ) {
            is UserDomainRuleValidation.Valid -> validation.rule
            is UserDomainRuleValidation.Invalid -> return@withContext DomainRuleSaveResult.ValidationError(
                when (validation.reason) {
                    UserDomainRuleValidation.Reason.INVALID_DOMAIN -> application.getString(R.string.rule_invalid_domain)
                    UserDomainRuleValidation.Reason.PUBLIC_SUFFIX_RESOLVER_UNAVAILABLE ->
                        application.getString(R.string.rule_suffix_unavailable)
                    UserDomainRuleValidation.Reason.PUBLIC_SUFFIX_DOMAIN ->
                        application.getString(R.string.rule_public_suffix_subdomains)
                }
            )
        }

        val entity = UserDomainRuleEntity(
            domain = rule.domain,
            action = rule.action.name,
            includeSubdomains = rule.includeSubdomains
        )
        try {
            if (!dnsDao.saveUserDomainRule(entity, expectedRevision)) {
                return@withContext DomainRuleSaveResult.Conflict(
                    dnsDao.getUserDomainRule(rule.domain, rule.includeSubdomains)
                )
            }
            addLog(application.getString(R.string.rule_saved_log, rule.domain, rule.action.name))
            requestDomainPolicyReload()
            DomainRuleSaveResult.Saved
        } catch (exception: CancellationException) {
            throw exception
        } catch (exception: Exception) {
            logError("DnsVpnViewModel", "Failed to save user domain rule", exception)
            DomainRuleSaveResult.ValidationError(
                application.getString(R.string.rule_save_error, exception.localizedMessage ?: application.getString(R.string.database_error))
            )
        }
    }

    suspend fun deleteDomainRule(rule: UserDomainRuleEntity) = withContext(Dispatchers.IO) {
        try {
            dnsDao.deleteUserDomainRule(rule.domain, rule.includeSubdomains)
            addLog(application.getString(R.string.rule_deleted_log, rule.domain))
            requestDomainPolicyReload()
        } catch (exception: CancellationException) {
            throw exception
        } catch (exception: Exception) {
            logError("DnsVpnViewModel", "Failed to delete user domain rule", exception)
            addLog(application.getString(R.string.rule_delete_error, rule.domain, exception.localizedMessage ?: application.getString(R.string.database_error)))
            throw exception
        }
    }

    suspend fun allowBlockedDomain(domain: String): DomainRuleUndoToken = withContext(Dispatchers.IO) {
        val validated = UserDomainRuleValidator.validate(
            domain = domain,
            action = DomainRuleAction.ALLOW,
            includeSubdomains = false
        ) as? UserDomainRuleValidation.Valid
            ?: throw IllegalArgumentException(application.getString(R.string.rule_blocked_event_invalid))
        val rule = UserDomainRuleEntity(
            domain = validated.rule.domain,
            action = DomainRuleAction.ALLOW.name,
            includeSubdomains = false
        )
        val previous = dnsDao.replaceUserDomainRule(rule)
        addLog(application.getString(R.string.rule_allowed_log, rule.domain))
        requestDomainPolicyReload()
        DomainRuleUndoToken(
            domain = rule.domain,
            includeSubdomains = false,
            expectedRevision = rule.revision,
            previous = previous
        )
    }

    suspend fun undoDomainRule(token: DomainRuleUndoToken): Boolean = withContext(Dispatchers.IO) {
        val restored = dnsDao.restoreUserDomainRule(
            domain = token.domain,
            includeSubdomains = token.includeSubdomains,
            expectedRevision = token.expectedRevision,
            previous = token.previous
        )
        if (restored) {
            addLog(application.getString(R.string.rule_undone_log, token.domain))
            requestDomainPolicyReload()
        }
        restored
    }

    private fun requestDomainPolicyReload() {
        val lifecycleState = DnsVpnService.lifecycleStateFlow.value
        if (lifecycleState != VpnLifecycleState.STARTING && lifecycleState != VpnLifecycleState.RUNNING) {
            return
        }
        val intent = Intent(getApplication(), DnsVpnService::class.java).apply {
            action = DnsVpnService.ACTION_RELOAD_DOMAIN_POLICY
        }
        try {
            getApplication<Application>().startService(intent)
        } catch (exception: Exception) {
            logError("DnsVpnViewModel", "Failed to request active domain policy reload", exception)
            addLog(application.getString(R.string.rule_restart_required_log))
        }
    }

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
        collectServiceFlow(DnsVpnService.liveDecisionEventsFlow, _blockedEvents)
        collectServiceFlow(DnsVpnService.rulePolicyStatusFlow, _rulePolicyStatus)

        viewModelScope.launch {
            dnsDao.getBypassedAppsFlow().collect { _bypassedApps.value = it }
        }
    }

    fun setSearchQuery(query: String) {
        _searchQuery.value = query
    }

    fun refreshInstalledAppsIfNeeded() = refreshInstalledApps()

    fun refreshInstalledApps() {
        val current = _appLoadStatus.value
        if (current == AppLoadStatus.LOADING || !_appLoadStatus.compareAndSet(current, AppLoadStatus.LOADING)) return

        viewModelScope.launch {
            var result = AppLoadStatus.IDLE
            try {
                _installedApps.value = installedAppsLoader()
                _appInventoryRevision.value += 1
            } catch (exception: CancellationException) {
                throw exception
            } catch (exception: Exception) {
                logError("DnsVpnViewModel", "Failed to load installed apps", exception)
                result = AppLoadStatus.FAILED
            } finally {
                _appLoadStatus.value = result
            }
        }
    }

    private fun isPackageInstalled(packageName: String, packageManager: PackageManager): Boolean =
        try {
            packageManager.getApplicationInfo(packageName, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }

    private fun getInstalledLauncherApps(): List<AppInfo> {
        val pm = getApplication<Application>().packageManager
        val mainIntent = Intent(Intent.ACTION_MAIN, null).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val resolveInfos = pm.queryIntentActivities(mainIntent, 0)
        val ownPackageName = getApplication<Application>().packageName

        val list = mutableListOf<AppInfo>()
        val processedPackages = mutableSetOf<String>()

        for (resolveInfo in resolveInfos) {
            val packageName = resolveInfo.activityInfo.packageName
            if (packageName == ownPackageName || processedPackages.contains(packageName)) {
                continue
            }
            processedPackages.add(packageName)

            try {
                val appLabel = resolveInfo.loadLabel(pm).toString()
                list.add(AppInfo(packageName, appLabel, isBypassed = false))
            } catch (e: Exception) {
                // Ignore application loading failure
            }
        }
        return list
    }

    fun toggleAppBypass(packageName: String, appName: String, shouldBypass: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                if (shouldBypass) {
                    dnsDao.insertBypassedApp(BypassedApp(packageName, appName, isBypassed = true))
                    addLog(application.getString(R.string.excluded_app_added_log, appName, packageName))
                } else {
                    dnsDao.deleteBypassedAppByPackage(packageName)
                    addLog(application.getString(R.string.excluded_app_removed_log, appName))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                logError("DnsVpnViewModel", "Failed to update bypassed app", e)
                addLog(application.getString(R.string.excluded_app_update_failed_log, appName))
                return@launch
            }

            // If VPN is running, warn that a restart will capture the new split tunnel
            if (_vpnLifecycleState.value == VpnLifecycleState.RUNNING) {
                addLog(application.getString(R.string.excluded_apps_restart_log))
            }
        }
    }

    fun selectDnsServer(serverId: Int) {
        val resolverNoticeCommand = beginResolverCommandNotice()
        val persisted = AtomicBoolean(false)
        val unsupportedSystemResolver = AtomicBoolean(false)
        val operations = resolverCommandOperations
        val submission = resolverCommandCoordinator.submit { revision ->
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q &&
                dnsDao.getDnsServerById(serverId)?.resolverMode == DnsResolverMode.SYSTEM
            ) {
                unsupportedSystemResolver.set(true)
                ResolverCommandApplyStatus.NOT_SAVED
            } else if (!operations.setActiveDnsServer(serverId)) {
                ResolverCommandApplyStatus.NOT_SAVED
            } else {
                persisted.set(true)
                val activeServer = operations.getActiveDnsServer()
                if (resolverCommandCoordinator.dispatchIfCurrent(revision, activeServer, operations.dispatch)) {
                    ResolverCommandApplyStatus.APPLIED
                } else {
                    ResolverCommandApplyStatus.SAVED_UNSYNCED
                }
            }
        }
        resolverCommandWaiterScope.launch(Dispatchers.IO) {
            when (val result = awaitResolverCommandResult(submission.result, persisted)) {
                is ResolverCommandResult.Completed -> {
                    when (result.value) {
                        ResolverCommandApplyStatus.NOT_SAVED ->
                            showResolverCommandMessage(
                                if (unsupportedSystemResolver.get()) application.getString(R.string.resolver_system_android_required)
                                else application.getString(R.string.resolver_missing),
                                resolverNoticeCommand
                            )
                        ResolverCommandApplyStatus.SAVED_UNSYNCED -> {
                            addLog(application.getString(R.string.resolver_select_saved_unsynced))
                            publishResolverNotice(
                                resolverNoticeCommand,
                                application.getString(R.string.resolver_select_saved_unsynced)
                            )
                        }
                        ResolverCommandApplyStatus.APPLIED -> publishResolverNotice(resolverNoticeCommand, null)
                    }
                }
                is ResolverCommandResult.Failed -> {
                    reportResolverCommandFailure(
                        "DNS selection command failed",
                        result.cause,
                        if (result.persisted) {
                            application.getString(R.string.resolver_select_saved_unsynced)
                        } else {
                            application.getString(R.string.resolver_select_not_saved)
                        },
                        resolverNoticeCommand
                    )
                }
            }
        }
    }
    private fun sendResolverUpdate(server: DnsServer, revision: Long) {
        val intent = Intent(getApplication(), DnsVpnService::class.java).apply {
            action = DnsVpnService.ACTION_UPDATE_DNS
            putExtra("resolverId", server.id)
            putExtra(DnsVpnService.EXTRA_RESOLVER_COMMAND_REVISION, revision)
        }
        getApplication<Application>().startService(intent)
    }

    fun setPlaintextFallback(server: DnsServer, allow: Boolean) {
        if (server.resolverMode == DnsResolverMode.SYSTEM) return

        val resolverNoticeCommand = beginResolverCommandNotice()
        if (!allow && !DohEndpointConfiguration.hasUsableEncryptedEndpoint(server)) {
            val message = application.getString(R.string.resolver_requires_encrypted_endpoint)
            addLog(application.getString(R.string.resolver_strict_failed_log, message))
            publishResolverNotice(resolverNoticeCommand, message)
            return
        }

        val persisted = AtomicBoolean(false)
        val operations = resolverCommandOperations
        val submission = resolverCommandCoordinator.submitFallbackPolicy(
            server.id,
            onSubmitted = { revision ->
                DnsVpnService.requestPlaintextFallbackAllowed(server.id, revision, allow)
            }
        ) { revision, applyRuntimeFence ->
            persistFallbackPolicy(
                allow = allow,
                applyRuntimePolicy = { allowed ->
                    var policyApplied = false
                    val current = applyRuntimeFence {
                        policyApplied = if (allowed) {
                            DnsVpnService.applyStoredPlaintextFallbackPolicy(
                                server.id,
                                revision,
                                allowed
                            )
                        } else {
                            DnsVpnService.requestPlaintextFallbackAllowed(
                                server.id,
                                revision,
                                allowed
                            )
                        }
                    }
                    current && policyApplied
                },
                onPersisted = {
                    persisted.set(true)
                    DnsVpnService.markPlaintextFallbackPolicyPersisted(
                        server.id,
                        revision,
                        allow
                    )
                },
                persist = { operations.updatePlaintextFallback(server.id, allow) > 0 },
                dispatch = {
                    val activeServer = operations.getActiveDnsServer()
                    resolverCommandCoordinator.dispatchIfCurrent(revision, activeServer, operations.dispatch)
                }
            )
        }
        resolverCommandWaiterScope.launch(Dispatchers.IO) {
            when (val result = awaitResolverCommandResult(submission.result, persisted)) {
                is ResolverCommandResult.Completed -> {
                    when (result.value) {
                        ResolverCommandApplyStatus.APPLIED -> {
                            publishResolverNotice(resolverNoticeCommand, null)
                            addLog(
                                if (allow) application.getString(R.string.resolver_fallback_enabled_log)
                                else application.getString(R.string.resolver_fallback_disabled_log)
                            )
                        }
                        ResolverCommandApplyStatus.NOT_SAVED ->
                            showResolverCommandMessage(
                                if (allow) application.getString(R.string.resolver_fallback_not_saved)
                                else application.getString(R.string.resolver_strict_not_saved),
                                resolverNoticeCommand
                            )
                        ResolverCommandApplyStatus.SAVED_UNSYNCED -> {
                            addLog(application.getString(R.string.resolver_transport_saved_unsynced))
                            publishResolverNotice(
                                resolverNoticeCommand,
                                application.getString(R.string.resolver_transport_saved_unsynced)
                            )
                        }
                    }
                }
                is ResolverCommandResult.Failed -> {
                    reportResolverCommandFailure(
                        "DNS fallback policy command failed",
                        result.cause,
                        if (result.persisted) {
                            if (allow) application.getString(R.string.resolver_fallback_saved_unsynced)
                            else application.getString(R.string.resolver_strict_saved_unsynced)
                        } else {
                            if (allow) application.getString(R.string.resolver_fallback_not_saved)
                            else application.getString(R.string.resolver_strict_not_saved)
                        },
                        resolverNoticeCommand
                    )
                }
            }
        }
    }
    suspend fun addCustomDnsServer(
        name: String,
        primaryIp: String,
        secondaryIp: String?,
        allowPlaintextFallback: Boolean,
        primaryDohUrl: String? = null,
        primaryDohBootstrapIps: String? = null,
        secondaryDohUrl: String? = null,
        secondaryDohBootstrapIps: String? = null
    ): String? {
        return withContext(Dispatchers.IO) {
            val trimmedName = name.trim()
            val enteredPrimary = primaryIp.trim()
            val enteredSecondary = secondaryIp?.trim()?.takeIf(String::isNotEmpty)
            val trimmedPrimary = IpAddressLiteral.parse(enteredPrimary)?.normalized
            val trimmedSec = enteredSecondary?.let { IpAddressLiteral.parse(it)?.normalized }
            val trimmedPrimaryDohUrl = primaryDohUrl?.trim()?.takeIf(String::isNotEmpty)
            val trimmedPrimaryBootstrap = primaryDohBootstrapIps?.trim().orEmpty()
            val trimmedSecondaryDohUrl = secondaryDohUrl?.trim()?.takeIf(String::isNotEmpty)
            val trimmedSecondaryBootstrap = secondaryDohBootstrapIps?.trim().orEmpty()

            if (trimmedName.isEmpty()) {
                return@withContext application.getString(R.string.resolver_name_required)
            }
            if (trimmedPrimary == null) {
                return@withContext application.getString(R.string.resolver_primary_ip_invalid)
            }
            if (enteredSecondary != null && trimmedSec == null) {
                return@withContext application.getString(R.string.resolver_secondary_ip_invalid)
            }

            val dohError = sequenceOf(
                DohEndpointConfiguration.validationError(
                    trimmedPrimaryDohUrl.orEmpty(),
                    trimmedPrimaryBootstrap,
                    strict = !allowPlaintextFallback
                ),
                DohEndpointConfiguration.validationError(
                    trimmedSecondaryDohUrl.orEmpty(),
                    trimmedSecondaryBootstrap,
                    strict = !allowPlaintextFallback
                )
            ).filterNotNull().firstOrNull()
            if (dohError != null) {
                return@withContext application.getString(dohError)
            }
            if (!allowPlaintextFallback && !DohEndpointConfiguration.hasUsableEncryptedEndpoint(
                    trimmedPrimary,
                    trimmedSec,
                    trimmedPrimaryDohUrl,
                    trimmedPrimaryBootstrap,
                    trimmedSecondaryDohUrl,
                    trimmedSecondaryBootstrap
                )
            ) {
                return@withContext application.getString(R.string.resolver_requires_encrypted_endpoint)
            }

            val newDns = DnsServer(
                name = trimmedName,
                primaryIp = trimmedPrimary,
                secondaryIp = trimmedSec,
                isCustom = true,
                isActive = false,
                allowPlaintextFallback = allowPlaintextFallback,
                primaryDohUrl = trimmedPrimaryDohUrl,
                primaryDohBootstrapIps = DohEndpointConfiguration
                    .parseBootstrapIpAddresses(trimmedPrimaryBootstrap)
                    ?.takeIf { it.isNotEmpty() }
                    ?.joinToString(","),
                secondaryDohUrl = trimmedSecondaryDohUrl,
                secondaryDohBootstrapIps = DohEndpointConfiguration
                    .parseBootstrapIpAddresses(trimmedSecondaryBootstrap)
                    ?.takeIf { it.isNotEmpty() }
                    ?.joinToString(",")
            )
            try {
                val duplicate = db.withTransaction {
                    val index = DnsResolverIndex(dnsDao.getDnsServersList())
                    when {
                        index.hasName(trimmedName) ->
                            application.getString(R.string.resolver_duplicate_name, trimmedName)
                        index.hasAddress(trimmedPrimary, trimmedSec) ->
                            application.getString(R.string.resolver_duplicate_addresses)
                        index.hasPrimary(trimmedPrimary) ->
                            application.getString(R.string.resolver_duplicate_primary_ip, trimmedPrimary)
                        else -> {
                            dnsDao.insertDnsServer(newDns)
                            null
                        }
                    }
                }
                if (duplicate != null) return@withContext duplicate
                addLog(application.getString(R.string.resolver_custom_added_log, newDns.name, newDns.primaryIp))
                null
            } catch (exception: CancellationException) {
                throw exception
            } catch (exception: Exception) {
                logError("DnsVpnViewModel", "Failed to add custom DNS server", exception)
                application.getString(R.string.resolver_add_failed)
            }
        }
    }

    fun deleteDnsServer(server: DnsServer) {
        val resolverNoticeCommand = beginResolverCommandNotice()
        val persisted = AtomicBoolean(false)
        val operations = resolverCommandOperations
        val submission = resolverCommandCoordinator.submit { revision ->
            if (!operations.deleteDnsServerSafely(server.id)) {
                ResolverCommandApplyStatus.NOT_SAVED
            } else {
                persisted.set(true)
                val activeServer = operations.getActiveDnsServer()
                if (resolverCommandCoordinator.dispatchIfCurrent(revision, activeServer, operations.dispatch)) {
                    ResolverCommandApplyStatus.APPLIED
                } else {
                    ResolverCommandApplyStatus.SAVED_UNSYNCED
                }
            }
        }
        resolverCommandWaiterScope.launch(Dispatchers.IO) {
            when (val result = awaitResolverCommandResult(submission.result, persisted)) {
                is ResolverCommandResult.Completed -> {
                    when (result.value) {
                        ResolverCommandApplyStatus.NOT_SAVED -> {
                            addLog(application.getString(R.string.resolver_delete_last_log))
                            publishResolverNotice(
                                resolverNoticeCommand,
                                application.getString(R.string.resolver_delete_last)
                            )
                        }
                        ResolverCommandApplyStatus.SAVED_UNSYNCED -> {
                            addLog(application.getString(R.string.resolver_delete_saved_unsynced))
                            publishResolverNotice(
                                resolverNoticeCommand,
                                application.getString(R.string.resolver_delete_saved_unsynced)
                            )
                        }
                        ResolverCommandApplyStatus.APPLIED -> {
                            publishResolverNotice(resolverNoticeCommand, null)
                            addLog(application.getString(R.string.resolver_deleted_log, server.name))
                        }
                    }
                }
                is ResolverCommandResult.Failed -> {
                    reportResolverCommandFailure(
                        "DNS deletion command failed",
                        result.cause,
                        if (result.persisted) {
                            application.getString(R.string.resolver_delete_saved_unsynced)
                        } else {
                            application.getString(R.string.resolver_delete_not_saved)
                        },
                        resolverNoticeCommand
                    )
                }
            }
        }
    }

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
        try {
            val intent = Intent(getApplication(), DnsVpnService::class.java).apply {
                action = DnsVpnService.ACTION_CLEAR_LOGS
            }
            getApplication<Application>().startService(intent)
        } catch (e: Exception) {
            logError("DnsVpnViewModel", "Failed to request VPN log clear", e)
        }

        // snappiness backup values
        _liveLogs.value = emptyList()
        _diagnostics.value = DnsDiagnosticsSnapshot()
        _blockedEvents.value = emptyList()
    }
}
