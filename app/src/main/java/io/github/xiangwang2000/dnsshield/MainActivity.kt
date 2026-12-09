package io.github.xiangwang2000.dnsshield

import android.Manifest
import android.app.Activity
import android.app.NotificationManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyDiagnostics
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.blocking.PublicSuffixResolverStatus
import io.github.xiangwang2000.dnsshield.blocking.RuleBlocklistSource
import io.github.xiangwang2000.dnsshield.blocking.RulePolicyStatus
import io.github.xiangwang2000.dnsshield.data.DnsResolverMode
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.service.DnsDecisionEvent
import io.github.xiangwang2000.dnsshield.service.UnderlyingNetworkConnectivity
import io.github.xiangwang2000.dnsshield.service.DnsDiagnosticsSnapshot
import io.github.xiangwang2000.dnsshield.service.DnsTransportStatus
import io.github.xiangwang2000.dnsshield.service.DnsVpnService
import io.github.xiangwang2000.dnsshield.service.displayText
import io.github.xiangwang2000.dnsshield.service.technicalDisplayText
import io.github.xiangwang2000.dnsshield.service.DohEndpointConfiguration
import io.github.xiangwang2000.dnsshield.service.VpnLifecycleState
import io.github.xiangwang2000.dnsshield.service.isIpLiteral
import io.github.xiangwang2000.dnsshield.ui.AppUpdateAction
import io.github.xiangwang2000.dnsshield.ui.DnsBackupDialog
import io.github.xiangwang2000.dnsshield.ui.DomainRulesTab
import io.github.xiangwang2000.dnsshield.ui.ExemptAppsTab
import io.github.xiangwang2000.dnsshield.ui.LogsTab
import io.github.xiangwang2000.dnsshield.ui.theme.*
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleSaveResult
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleUndoToken
import io.github.xiangwang2000.dnsshield.viewmodel.DnsShieldUiState
import io.github.xiangwang2000.dnsshield.viewmodel.DnsVpnViewModel
import io.github.xiangwang2000.dnsshield.viewmodel.LocalBlocklistController
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onResume() {
        super.onResume()
        DnsVpnService.refreshAlwaysOnVpnStatus()
    }

    override fun onStart() {
        super.onStart()
        DnsVpnService.setUiForeground(true)
    }

    override fun onStop() {
        DnsVpnService.setUiForeground(false)
        super.onStop()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        )
        setContent {
            MyApplicationTheme {
                Scaffold(
                    modifier = Modifier
                        .fillMaxSize()
                        .testTag("main_scaffold"),
                    containerColor = MaterialTheme.colorScheme.background
                ) { innerPadding ->
                    DnsShieldDashboard(
                        modifier = Modifier.padding(innerPadding),
                        headerAction = {
                            if (BuildConfig.APPLICATION_ID == "io.github.xiangwang2000.dnsshield") AppUpdateAction()
                        }
                    )
                }
            }
        }
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= android.content.ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN) {
            try {
                io.github.xiangwang2000.dnsshield.viewmodel.AppIconCache.clear()
            } catch (e: Exception) {
                android.util.Log.w("MainActivity", "Failed to clear AppIconCache", e)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DnsShieldDashboard(
    modifier: Modifier = Modifier,
    viewModel: DnsVpnViewModel = viewModel(),
    prepareVpn: (Context) -> Intent? = VpnService::prepare,
    headerAction: (@Composable () -> Unit)? = null
) {
    val context = LocalContext.current
    val localizedResources = LocalResources.current
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    var showBackup by rememberSaveable { mutableStateOf(false) }

    // Register Launcher for VpnService Intent confirmation (System Permission Interceptor)
    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
        onResult = { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                viewModel.startVpn(context)
            } else {
                Toast.makeText(context, localizedResources.getString(R.string.dashboard_vpn_permission_required), Toast.LENGTH_SHORT).show()
            }
        }
    )

    fun prepareAndStartVpn() {
        try {
            val vpnIntent = prepareVpn(context)
            if (vpnIntent != null) {
                vpnPrepareLauncher.launch(vpnIntent)
            } else {
                viewModel.startVpn(context)
            }
        } catch (e: Exception) {
            android.util.Log.e("MainActivity", "Failed to prepare/launch VPN service", e)
            Toast.makeText(
                context,
                localizedResources.getString(R.string.dashboard_vpn_start_failed, e.localizedMessage.orEmpty()),
                Toast.LENGTH_LONG
            ).show()
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
        onResult = { granted ->
            if (!granted) {
                Toast.makeText(
                    context,
                    localizedResources.getString(R.string.dashboard_notification_permission_denied),
                    Toast.LENGTH_LONG
                ).show()
            }
            // Notification denial must not block the VPN; continue with the normal flow.
            prepareAndStartVpn()
        }
    )

    // Clear, clean, authorized action handler for toggling the VPN protection layer
    val handleToggleVpn = {
        when (uiState.vpnLifecycleState) {
            VpnLifecycleState.RUNNING,
            VpnLifecycleState.STARTING -> viewModel.toggleVpn(context)
            VpnLifecycleState.STOPPING -> Unit
            VpnLifecycleState.STOPPED,
            VpnLifecycleState.FAILED -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    requiresNotificationPermission(
                        sdkInt = Build.VERSION.SDK_INT,
                        permissionGranted = ContextCompat.checkSelfPermission(
                            context,
                            Manifest.permission.POST_NOTIFICATIONS
                        ) == PackageManager.PERMISSION_GRANTED
                    )
                ) {
                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    prepareAndStartVpn()
                }
            }
        }
    }

    DnsShieldScreen(
        uiState = uiState,
        onToggleVpn = handleToggleVpn,
        onToggleBlockingPause = { viewModel.toggleBlockingPause() },
        onSelectDns = { viewModel.selectDnsServer(it) },
        onAddCustomDns = { name, pri, sec, allowPlaintext, primaryDoh, primaryBootstrap, secondaryDoh, secondaryBootstrap ->
            viewModel.addCustomDnsServer(
                name,
                pri,
                sec,
                allowPlaintext,
                primaryDoh,
                primaryBootstrap,
                secondaryDoh,
                secondaryBootstrap
            )
        },
        onDeleteDns = { viewModel.deleteDnsServer(it) },
        onSetPlaintextFallback = { server, allow -> viewModel.setPlaintextFallback(server, allow) },
        onSearchChange = { viewModel.setSearchQuery(it) },
        onToggleBypass = { pkg, name, active -> viewModel.toggleAppBypass(pkg, name, active) },
        onInfoCardDismiss = { viewModel.setInfoCardVisible(false) },
        onInfoCardRestore = { viewModel.setInfoCardVisible(true) },
        onClearLogs = { viewModel.clearVpnLogs() },
        onRestartVpn = { viewModel.restartVpn(context) },
        onLoadAppsIfNeeded = { viewModel.refreshInstalledAppsIfNeeded() },
        onRetryLoadApps = { viewModel.refreshInstalledApps() },
        onDomainRuleSearchChange = viewModel::setDomainRuleSearchQuery,
        onSaveDomainRule = viewModel::saveDomainRule,
        onDeleteDomainRule = viewModel::deleteDomainRule,
        onAllowBlockedDomain = viewModel::allowBlockedDomain,
        onUndoDomainRule = viewModel::undoDomainRule,
        onDismissResolverNotice = viewModel::dismissResolverNotice,
        onAcknowledgeAlwaysOnVpnReminder = viewModel::acknowledgeAlwaysOnVpnReminder,
        onOpenVpnSettings = { openVpnSettings(context) },
        headerAction = headerAction,
        onOpenBackup = { showBackup = true },
        localBlocklists = viewModel.localBlocklists,
        modifier = modifier
    )
    if (showBackup) {
        DnsBackupDialog(viewModel.backupController, onClose = { showBackup = false })
    }
}

@Composable
internal fun DnsShieldScreen(
    uiState: DnsShieldUiState,
    onToggleVpn: () -> Unit,
    onSelectDns: (Int) -> Unit,
    onAddCustomDns: suspend (String, String, String?, Boolean, String?, String?, String?, String?) -> String?,
    onDeleteDns: (DnsServer) -> Unit,
    onSetPlaintextFallback: (DnsServer, Boolean) -> Unit,
    onSearchChange: (String) -> Unit,
    onToggleBypass: (String, String, Boolean) -> Unit,
    onInfoCardDismiss: () -> Unit,
    onInfoCardRestore: () -> Unit,
    onClearLogs: () -> Unit,
    onRestartVpn: () -> Unit,
    onLoadAppsIfNeeded: () -> Unit,
    onDomainRuleSearchChange: (String) -> Unit,
    onSaveDomainRule: suspend (String, DomainRuleAction, Boolean, String?) -> DomainRuleSaveResult,
    onDeleteDomainRule: suspend (UserDomainRuleEntity) -> Unit,
    onAllowBlockedDomain: suspend (String) -> DomainRuleUndoToken,
    onUndoDomainRule: suspend (DomainRuleUndoToken) -> Boolean,
    modifier: Modifier = Modifier,
    onDismissResolverNotice: () -> Unit = {},
    onRetryLoadApps: () -> Unit = {},
    onAcknowledgeAlwaysOnVpnReminder: () -> Unit = {},
    onOpenVpnSettings: (() -> Unit)? = null,
    headerAction: (@Composable () -> Unit)? = null,
    onToggleBlockingPause: () -> Unit = {},
    onOpenBackup: (() -> Unit)? = null,
    localBlocklists: LocalBlocklistController? = null
) {
    val context = LocalContext.current
    val openVpnSettingsAction = onOpenVpnSettings ?: { openVpnSettings(context) }
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    var showAddDnsDialog by rememberSaveable { mutableStateOf(false) }
    BoxWithConstraints(
        modifier = modifier.fillMaxSize().imePadding()
            .background(MaterialTheme.colorScheme.background)
            .semantics { testTagsAsResourceId = true }
    ) {
        val compactHeight = maxHeight < 480.dp
        val useRail = maxWidth >= 600.dp || (compactHeight && maxWidth >= 480.dp)
        Row(Modifier.fillMaxSize()) {
            if (useRail) DashboardTabs(selectedTab, { selectedTab = it }, useRail = true, compactHeight = compactHeight)
            Column(Modifier.weight(1f)) {
                AppHeader(
                    uiState.vpnLifecycleState,
                    uiState.networkConnectivity,
                    isBlockingPaused = uiState.vpnLifecycleState == VpnLifecycleState.RUNNING &&
                        uiState.blockingPauseUntilElapsedRealtimeMillis?.let { it > SystemClock.elapsedRealtime() } == true,
                    trailingAction = headerAction
                )
                val contentModifier = Modifier.widthIn(max = 840.dp).fillMaxWidth().align(Alignment.CenterHorizontally)
                val resolverNotice = uiState.resolverNotice
                if (selectedTab == 0 && resolverNotice != null) {
                    Card(
                        modifier = contentModifier.padding(start = 16.dp, top = 8.dp, end = 16.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
                    ) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                stringResource(R.string.dashboard_resolver_notice_title),
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onErrorContainer
                            )
                            Text(
                                resolverNotice,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.testTag("resolver_notice")
                            )
                            TextButton(
                                onClick = onDismissResolverNotice,
                                modifier = Modifier.testTag("resolver_notice_dismiss")
                            ) {
                                Text(stringResource(R.string.dashboard_dismiss), color = MaterialTheme.colorScheme.onErrorContainer)
                            }
                        }
                    }
                }
                Box(contentModifier.weight(1f)) {
                    when (selectedTab) {
                        0 -> ControlCenterTab(
                            uiState = uiState,
                            onToggleVpn = onToggleVpn,
                            onShowLogs = { selectedTab = 3 },
                            onSelectDns = onSelectDns,
                            onAddDnsClicked = { showAddDnsDialog = true },
                            onDeleteDns = onDeleteDns,
                            onSetPlaintextFallback = onSetPlaintextFallback,
                            onAcknowledgeAlwaysOnVpnReminder = onAcknowledgeAlwaysOnVpnReminder,
                            onOpenVpnSettings = openVpnSettingsAction,
                            onToggleBlockingPause = onToggleBlockingPause,
                            onOpenBackup = onOpenBackup
                        )
                        1 -> {
                            LaunchedEffect(Unit) { onLoadAppsIfNeeded() }
                            ExemptAppsTab(
                                appSearchQuery = uiState.appSearchQuery,
                                onSearchChange = onSearchChange,
                                filteredApps = uiState.filteredApps,
                                isLoading = uiState.isLoadingApps,
                                appLoadError = uiState.appLoadError,
                                onRetryLoadApps = onRetryLoadApps,
                                onToggleBypass = onToggleBypass,
                                infoCardVisible = uiState.infoCardVisible,
                                onInfoCardVisibleChange = { visible ->
                                    if (visible) onInfoCardRestore() else onInfoCardDismiss()
                                }
                            )
                        }
                        2 -> DomainRulesTab(
                            rules = uiState.userDomainRules,
                            searchQuery = uiState.domainRuleSearchQuery,
                            onSearchChange = onDomainRuleSearchChange,
                            onSaveRule = onSaveDomainRule,
                            onDeleteRule = onDeleteDomainRule,
                            localBlocklists = localBlocklists
                        )
                        3 -> LogsTab(
                            logs = uiState.logs,
                            blockedEvents = uiState.blockedEvents,
                            userDomainRules = uiState.userDomainRules,
                            onClearLogs = onClearLogs,
                            onAllowBlockedDomain = onAllowBlockedDomain,
                            onUndoDomainRule = onUndoDomainRule
                        )
                    }
                }
                // Reserve real space so pending changes cannot cover list items.
                ApplyRestartBanner(
                    visible = uiState.vpnSettingsModified,
                    onRestart = onRestartVpn,
                    enabled = uiState.vpnLifecycleState == VpnLifecycleState.RUNNING ||
                        uiState.vpnLifecycleState == VpnLifecycleState.FAILED,
                    modifier = Modifier.widthIn(max = 840.dp).align(Alignment.CenterHorizontally)
                )
                if (!useRail) DashboardTabs(selectedTab, { selectedTab = it })
            }
        }
    }
    if (showAddDnsDialog) {
        AddDnsDialog(onDismiss = { showAddDnsDialog = false }, onConfirm = onAddCustomDns)
    }
}

@Composable
private fun protectionStatusLabel(
    state: VpnLifecycleState,
    networkConnectivity: UnderlyingNetworkConnectivity,
    isBlockingPaused: Boolean
): String = if (isBlockingPaused) stringResource(R.string.dashboard_status_blocking_paused) else when (state) {
    VpnLifecycleState.STOPPED -> stringResource(R.string.dashboard_status_protection_off)
    VpnLifecycleState.STARTING -> stringResource(R.string.dashboard_status_starting)
    VpnLifecycleState.RUNNING -> when (networkConnectivity) {
        UnderlyingNetworkConnectivity.OFFLINE -> stringResource(R.string.dashboard_status_waiting_network)
        UnderlyingNetworkConnectivity.UNKNOWN -> stringResource(R.string.dashboard_status_checking_network)
        UnderlyingNetworkConnectivity.CONNECTING -> stringResource(R.string.dashboard_status_connecting_network)
        UnderlyingNetworkConnectivity.CAPTIVE_PORTAL -> stringResource(R.string.dashboard_status_network_login)
        UnderlyingNetworkConnectivity.ONLINE -> stringResource(R.string.dashboard_status_protected)
    }
    VpnLifecycleState.STOPPING -> stringResource(R.string.dashboard_status_stopping)
    VpnLifecycleState.FAILED -> stringResource(R.string.dashboard_status_error)
}

@Composable
private fun protectionStatusColor(
    state: VpnLifecycleState,
    networkConnectivity: UnderlyingNetworkConnectivity,
    isBlockingPaused: Boolean
): Color = if (isBlockingPaused) MaterialTheme.colorScheme.tertiary else when (state) {
    VpnLifecycleState.RUNNING -> if (networkConnectivity == UnderlyingNetworkConnectivity.ONLINE) {
        MaterialTheme.colorScheme.primary
    } else MaterialTheme.colorScheme.tertiary
    VpnLifecycleState.FAILED -> MaterialTheme.colorScheme.error
    VpnLifecycleState.STARTING, VpnLifecycleState.STOPPING -> MaterialTheme.colorScheme.secondary
    VpnLifecycleState.STOPPED -> MaterialTheme.colorScheme.onSurfaceVariant
}

@Composable
fun AppHeader(
    lifecycleState: VpnLifecycleState,
    networkConnectivity: UnderlyingNetworkConnectivity = UnderlyingNetworkConnectivity.UNKNOWN,
    isBlockingPaused: Boolean = false,
    trailingAction: (@Composable () -> Unit)? = null
) {
    Row(
        Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Icon(Icons.Default.Shield, contentDescription = null, tint = protectionStatusColor(lifecycleState, networkConnectivity, isBlockingPaused))
        Text("DNS Shield", modifier = Modifier.weight(1f), style = MaterialTheme.typography.titleMedium,
            maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text(
            protectionStatusLabel(lifecycleState, networkConnectivity, isBlockingPaused),
            modifier = Modifier.testTag("protection_header_status").semantics { liveRegion = LiveRegionMode.Polite },
            style = MaterialTheme.typography.labelMedium,
            color = protectionStatusColor(lifecycleState, networkConnectivity, isBlockingPaused)
        )
        trailingAction?.invoke()
    }
}

@Composable
fun ProtectionStatusCard(
    lifecycleState: VpnLifecycleState,
    queryCount: Long,
    blockedAds: Long,
    onToggleVpn: () -> Unit,
    onShowLogs: () -> Unit,
    networkConnectivity: UnderlyingNetworkConnectivity = UnderlyingNetworkConnectivity.UNKNOWN,
    onToggleBlockingPause: () -> Unit = {},
    blockingPauseUntilElapsedRealtimeMillis: Long? = null,
    addressConflictMessageResource: Int? = null
) {
    val pauseRemainingMillis = rememberBlockingPauseRemainingMillis(blockingPauseUntilElapsedRealtimeMillis)
    val isBlockingPaused = lifecycleState == VpnLifecycleState.RUNNING && pauseRemainingMillis > 0L
    val actionLabel = when (lifecycleState) {
        VpnLifecycleState.STOPPED -> stringResource(R.string.dashboard_action_start_protection)
        VpnLifecycleState.STARTING -> stringResource(R.string.dashboard_action_cancel_start)
        VpnLifecycleState.RUNNING -> stringResource(R.string.dashboard_action_stop_protection)
        VpnLifecycleState.STOPPING -> stringResource(R.string.dashboard_action_stopping)
        VpnLifecycleState.FAILED -> stringResource(R.string.dashboard_action_retry_start)
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(20.dp),
        modifier = Modifier.fillMaxWidth().testTag("protection_status_card")
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Icon(
                    if (lifecycleState == VpnLifecycleState.FAILED) Icons.Default.ErrorOutline else Icons.Default.Shield,
                    contentDescription = null, tint = protectionStatusColor(lifecycleState, networkConnectivity, isBlockingPaused), modifier = Modifier.size(24.dp)
                )
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        protectionStatusLabel(lifecycleState, networkConnectivity, isBlockingPaused),
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.testTag("protection_status_label").semantics { heading() }
                    )
                    Text(
                        if (isBlockingPaused) stringResource(R.string.dashboard_description_blocking_paused) else when (lifecycleState) {
                            VpnLifecycleState.RUNNING -> when (networkConnectivity) {
                                UnderlyingNetworkConnectivity.OFFLINE -> stringResource(R.string.dashboard_description_offline)
                                UnderlyingNetworkConnectivity.UNKNOWN -> stringResource(R.string.dashboard_description_network_unknown)
                                UnderlyingNetworkConnectivity.CONNECTING -> stringResource(R.string.dashboard_description_network_connecting)
                                UnderlyingNetworkConnectivity.CAPTIVE_PORTAL -> stringResource(R.string.dashboard_description_captive_portal)
                                UnderlyingNetworkConnectivity.ONLINE -> stringResource(R.string.dashboard_description_online)
                            }
                            VpnLifecycleState.STARTING -> stringResource(R.string.dashboard_description_starting)
                            VpnLifecycleState.STOPPING -> stringResource(R.string.dashboard_description_stopping)
                            VpnLifecycleState.FAILED -> stringResource(
                                addressConflictMessageResource ?: R.string.dashboard_description_error
                            )
                            VpnLifecycleState.STOPPED -> stringResource(R.string.dashboard_description_stopped)
                        },
                        modifier = Modifier.testTag("protection_status_description"),
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Button(
                onClick = onToggleVpn,
                enabled = lifecycleState != VpnLifecycleState.STOPPING,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("power_button"),
                colors = if (lifecycleState == VpnLifecycleState.RUNNING) {
                    ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                        contentColor = MaterialTheme.colorScheme.onSurface
                    )
                } else ButtonDefaults.buttonColors()
            ) {
                if (lifecycleState == VpnLifecycleState.STOPPING) {
                    CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                } else {
                    Icon(Icons.Default.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(20.dp))
                }
                Spacer(Modifier.width(8.dp))
                Text(actionLabel)
            }
            if (lifecycleState == VpnLifecycleState.RUNNING) {
                if (isBlockingPaused) {
                    val secondsRemaining = (pauseRemainingMillis + 999L) / 1_000L
                    val remainingTime = String.format(
                        java.util.Locale.ROOT,
                        "%d:%02d",
                        secondsRemaining / 60L,
                        secondsRemaining % 60L
                    )
                    Text(
                        stringResource(R.string.dashboard_pause_time_remaining, remainingTime),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.tertiary,
                        modifier = Modifier.testTag("blocking_pause_status")
                    )
                }
                OutlinedButton(
                    onClick = onToggleBlockingPause,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("blocking_pause_button")
                ) {
                    Text(
                        if (isBlockingPaused) stringResource(R.string.dashboard_pause_resume)
                        else stringResource(R.string.dashboard_pause_five_minutes)
                    )
                }
            }
            if (lifecycleState == VpnLifecycleState.FAILED) {
                TextButton(onClick = onShowLogs, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.dashboard_view_operation_log))
                }
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                StatCard(stringResource(R.string.dashboard_stat_dns_requests), queryCount.toString(), Modifier.weight(1f).testTag("stat_query_count"))
                StatCard(stringResource(R.string.dashboard_stat_blocked_requests), blockedAds.toString(), Modifier.weight(1f).testTag("stat_blocked_ads"))
            }
            Text(
                stringResource(R.string.dashboard_statistics_scope),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("statistics_scope")
            )
        }
    }
}

@Composable
private fun rememberBlockingPauseRemainingMillis(deadlineElapsedRealtimeMillis: Long?): Long {
    val lifecycleOwner = LocalLifecycleOwner.current
    var isStarted by remember(lifecycleOwner) {
        mutableStateOf(lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED))
    }
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, _ ->
            isStarted = lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    var nowElapsedRealtime by remember(deadlineElapsedRealtimeMillis) {
        mutableLongStateOf(SystemClock.elapsedRealtime())
    }
    LaunchedEffect(deadlineElapsedRealtimeMillis, isStarted) {
        val deadline = deadlineElapsedRealtimeMillis ?: return@LaunchedEffect
        if (!isStarted) return@LaunchedEffect
        while (true) {
            nowElapsedRealtime = SystemClock.elapsedRealtime()
            if (nowElapsedRealtime >= deadline) break
            delay(minOf(1_000L, deadline - nowElapsedRealtime))
        }
    }
    return ((deadlineElapsedRealtimeMillis ?: 0L) - nowElapsedRealtime).coerceAtLeast(0L)
}

@Composable
fun DashboardTabs(
    selectedTab: Int,
    onTabSelected: (Int) -> Unit,
    useRail: Boolean = false,
    compactHeight: Boolean = false
) {
    val labels = listOf(
        stringResource(R.string.dashboard_tab_protection),
        stringResource(R.string.dashboard_tab_excluded_apps),
        stringResource(R.string.dashboard_tab_domain_rules),
        stringResource(R.string.dashboard_tab_operation_log)
    )
    val icons = listOf(Icons.Default.Shield, Icons.Default.AppBlocking, Icons.Default.Dns, Icons.Default.History)
    val tags = listOf("tab_control", "tab_exempt", "tab_domain_rules", "tab_logs")
    val navigationLabels = if (LocalDensity.current.fontScale >= 1.6f) {
        listOf(
            stringResource(R.string.dashboard_tab_protection),
            stringResource(R.string.dashboard_tab_excluded_apps_multiline),
            stringResource(R.string.dashboard_tab_domain_rules_multiline),
            stringResource(R.string.dashboard_tab_operation_log_multiline)
        )
    } else labels
    if (useRail) {
        NavigationRail(
            modifier = Modifier.fillMaxHeight().verticalScroll(rememberScrollState()),
            containerColor = MaterialTheme.colorScheme.surface,
            windowInsets = WindowInsets(0)
        ) {
            Spacer(Modifier.height(12.dp))
            labels.forEachIndexed { index, label ->
                NavigationRailItem(
                    selected = selectedTab == index, onClick = { onTabSelected(index) },
                    icon = { Icon(icons[index], contentDescription = if (compactHeight) label else null) },
                    label = if (compactHeight) null else { { Text(label, style = MaterialTheme.typography.labelMedium) } },
                    modifier = Modifier.testTag(tags[index])
                )
            }
        }
    } else {
        NavigationBar(containerColor = MaterialTheme.colorScheme.surface, windowInsets = WindowInsets(0)) {
            labels.forEachIndexed { index, label ->
                NavigationBarItem(
                    selected = selectedTab == index, onClick = { onTabSelected(index) },
                    icon = { Icon(icons[index], contentDescription = null) },
                    label = { Text(navigationLabels[index], style = MaterialTheme.typography.labelMedium, textAlign = TextAlign.Center) },
                    modifier = Modifier.testTag(tags[index])
                )
            }
        }
    }
}

@Composable
fun ApplyRestartBanner(visible: Boolean, onRestart: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true) {
    if (!visible) return
    Surface(
        color = MaterialTheme.colorScheme.tertiaryContainer,
        contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
        modifier = modifier.fillMaxWidth().testTag("apply_restart_banner")
    ) {
        Row(
            Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(stringResource(R.string.dashboard_restart_required_exclusions), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
            TextButton(onClick = onRestart, enabled = enabled, modifier = Modifier.heightIn(min = 48.dp).testTag("apply_restart_button")) {
                Text(stringResource(R.string.dashboard_restart_apply), color = MaterialTheme.colorScheme.onTertiaryContainer)
            }
        }
    }
}

@Composable
fun StatCard(title: String, value: String, modifier: Modifier = Modifier) {
    Column(modifier.semantics(mergeDescendants = true) {}, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
    }
}

internal fun requiresNotificationPermission(sdkInt: Int, permissionGranted: Boolean): Boolean =
    sdkInt >= Build.VERSION_CODES.TIRAMISU && !permissionGranted

private fun vpnNotificationsEnabled(context: android.content.Context): Boolean {
    if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) return false
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return true
    val manager = context.getSystemService(NotificationManager::class.java) ?: return true
    val channel = manager.getNotificationChannel(DnsVpnService.VPN_NOTIFICATION_CHANNEL_ID) ?: return true
    return channel.importance != NotificationManager.IMPORTANCE_NONE
}

@Composable
private fun NotificationPermissionNotice() {
    val context = LocalContext.current
    var notificationsEnabled by remember { mutableStateOf(vpnNotificationsEnabled(context)) }
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                notificationsEnabled = vpnNotificationsEnabled(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    if (notificationsEnabled) return

    Surface(
        color = MaterialTheme.colorScheme.tertiaryContainer,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("notification_permission_card")
            .semantics { liveRegion = LiveRegionMode.Polite }
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                stringResource(R.string.dashboard_notification_disabled_title),
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onTertiaryContainer
            )
            Text(
                stringResource(R.string.dashboard_notification_disabled_description),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onTertiaryContainer
            )
            TextButton(
                onClick = {
                    val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                            .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                    } else {
                        Intent(
                            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                            Uri.fromParts("package", context.packageName, null)
                        )
                    }
                    runCatching { context.startActivity(intent) }
                },
                modifier = Modifier.heightIn(min = 48.dp).testTag("open_notification_settings")
            ) {
                Text(stringResource(R.string.dashboard_open_notification_settings), color = MaterialTheme.colorScheme.onTertiaryContainer)
            }
        }
    }
}

@Composable
fun ControlCenterTab(
    uiState: DnsShieldUiState,
    onToggleVpn: () -> Unit,
    onShowLogs: () -> Unit,
    onSelectDns: (Int) -> Unit,
    onAddDnsClicked: () -> Unit,
    onDeleteDns: (DnsServer) -> Unit,
    onSetPlaintextFallback: (DnsServer, Boolean) -> Unit,
    onAcknowledgeAlwaysOnVpnReminder: () -> Unit,
    onOpenVpnSettings: () -> Unit,
    onToggleBlockingPause: () -> Unit = {},
    onOpenBackup: (() -> Unit)? = null
) {
    var deleteCandidate by remember { mutableStateOf<DnsServer?>(null) }
    val localizedResources = LocalResources.current
    var showResolverList by rememberSaveable { mutableStateOf(false) }
    var diagnosticsExpanded by rememberSaveable { mutableStateOf(false) }
    val listState = rememberLazyListState()
    val coroutineScope = rememberCoroutineScope()
    val isRunning = uiState.vpnLifecycleState == VpnLifecycleState.RUNNING
    val showPermissionNotice = isRunning || uiState.vpnLifecycleState == VpnLifecycleState.STARTING
    val showRulePolicyWarning = uiState.rulePolicyStatus.let {
        it.degradationReason != null || it.reloadError != null || it.publicSuffixStatus is PublicSuffixResolverStatus.Rejected
    }
    val showVpnSettingsReminder = uiState.shouldShowAlwaysOnVpnReminder
    val showVpnSettingsButton = isRunning && !showVpnSettingsReminder
    val visibleDnsServers = if (showResolverList) uiState.dnsServers else emptyList()
    LazyColumn(
        state = listState,
        modifier = Modifier.fillMaxSize().testTag("control_center_list"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            ProtectionStatusCard(
                lifecycleState = uiState.vpnLifecycleState,
                queryCount = uiState.queryCount,
                blockedAds = uiState.blockedAds,
                onToggleVpn = onToggleVpn,
                onShowLogs = onShowLogs,
                networkConnectivity = uiState.networkConnectivity,
                onToggleBlockingPause = onToggleBlockingPause,
                blockingPauseUntilElapsedRealtimeMillis = uiState.blockingPauseUntilElapsedRealtimeMillis,
                addressConflictMessageResource = uiState.addressConflictMessageResource
            )
        }
        if (showPermissionNotice) {
            item { NotificationPermissionNotice() }
        }
        if (showRulePolicyWarning) item { RulePolicyWarning(uiState.rulePolicyStatus) }
        item {
            Column(Modifier.padding(top = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.dashboard_resolvers_heading), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f).semantics { heading() })
                    FilledTonalButton(onClick = onAddDnsClicked, modifier = Modifier.heightIn(min = 48.dp).testTag("add_dns_button")) {
                        Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(stringResource(R.string.dashboard_add))
                    }
                }
                Text(
                    uiState.activeDnsServer?.let { activeServer ->
                        val activeName = if (activeServer.resolverMode == DnsResolverMode.SYSTEM) {
                            stringResource(R.string.resolver_system_dns)
                        } else {
                            activeServer.name
                        }
                        stringResource(R.string.dashboard_selected_dns, activeName)
                    } ?: stringResource(R.string.dashboard_resolver_loading),
                    style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("stat_active_dns"),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                TextButton(
                    onClick = { showResolverList = !showResolverList },
                    modifier = Modifier.heightIn(min = 48.dp).testTag("toggle_dns_resolver_list")
                ) {
                    Text(
                        if (showResolverList) stringResource(R.string.dashboard_collapse_resolvers)
                        else stringResource(R.string.dashboard_change_resolver)
                    )
                }
                if (uiState.vpnLifecycleState == VpnLifecycleState.RUNNING) {
                    Text(
                        if (uiState.activeDns.isBlank() || uiState.activeDns == "None") {
                            stringResource(R.string.dashboard_service_dns_unreported)
                        } else {
                            stringResource(R.string.dashboard_service_dns_applied, uiState.activeDns)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.testTag("service_applied_dns")
                    )
                }
            }
        }
        if (isRunning) item {
            Column(Modifier.fillMaxWidth().testTag("dns_transport_status"), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    stringResource(R.string.dashboard_transport_heading),
                    style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    uiState.dnsTransportStatus.displayText(localizedResources), style = MaterialTheme.typography.bodyMedium,
                    color = when (uiState.dnsTransportStatus) {
                        DnsTransportStatus.UNAVAILABLE_SYSTEM,
                        DnsTransportStatus.UNAVAILABLE_FALLBACK,
                        DnsTransportStatus.UNAVAILABLE_STRICT -> MaterialTheme.colorScheme.error
                        DnsTransportStatus.PLAINTEXT_UDP,
                        DnsTransportStatus.PLAINTEXT_TCP -> MaterialTheme.colorScheme.tertiary
                        else -> MaterialTheme.colorScheme.onSurface
                    }
                )
                if (
                    uiState.diagnostics.failed > 0L ||
                    uiState.dnsTransportStatus == DnsTransportStatus.UNAVAILABLE_SYSTEM ||
                    uiState.dnsTransportStatus == DnsTransportStatus.UNAVAILABLE_FALLBACK ||
                    uiState.dnsTransportStatus == DnsTransportStatus.UNAVAILABLE_STRICT
                ) {
                    TextButton(
                        onClick = {
                            diagnosticsExpanded = true
                            val diagnosticsIndex = (listState.layoutInfo.totalItemsCount - 2).coerceAtLeast(0)
                            coroutineScope.launch { listState.animateScrollToItem(diagnosticsIndex) }
                        },
                        modifier = Modifier.heightIn(min = 48.dp).testTag("view_dns_diagnostics")
                    ) {
                        Text(stringResource(R.string.dashboard_open_connection_diagnostics))
                    }
                }
            }
        }
        if (showVpnSettingsReminder) item {
            Card(
                modifier = Modifier.fillMaxWidth().testTag("always_on_vpn_reminder"),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer)
            ) {
                Column(
                    Modifier.fillMaxWidth().padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        stringResource(R.string.dashboard_always_on_title),
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onTertiaryContainer,
                        modifier = Modifier.testTag("always_on_vpn_reminder_title")
                    )
                    Text(
                        stringResource(R.string.dashboard_always_on_description),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onTertiaryContainer
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton(
                            onClick = {
                                onAcknowledgeAlwaysOnVpnReminder()
                                onOpenVpnSettings()
                            },
                            modifier = Modifier.heightIn(min = 48.dp).testTag("always_on_vpn_open_settings")
                        ) { Text(stringResource(R.string.dashboard_open_vpn_settings)) }
                        TextButton(
                            onClick = onAcknowledgeAlwaysOnVpnReminder,
                            modifier = Modifier.heightIn(min = 48.dp).testTag("always_on_vpn_dismiss")
                        ) { Text(stringResource(R.string.dashboard_dismiss)) }
                    }
                }
            }
        }
        if (showVpnSettingsButton) item {
            TextButton(
                onClick = onOpenVpnSettings,
                modifier = Modifier.heightIn(min = 48.dp).testTag("open_vpn_settings")
            ) {
                Text(stringResource(R.string.dashboard_vpn_settings))
            }
        }
        items(visibleDnsServers, key = { it.id }) { server ->
            DnsServerCard(
                server, isActive = server.id == uiState.activeDnsServer?.id, onSelect = { onSelectDns(server.id) },
                onSetPlaintextFallback = { onSetPlaintextFallback(server, it) }, onDelete = { deleteCandidate = server }
            )
        }
        if (onOpenBackup != null) item(key = "settings_backup") {
            TextButton(
                onClick = onOpenBackup,
                modifier = Modifier.heightIn(min = 48.dp).testTag("dns_backup_open")
            ) { Text(stringResource(R.string.backup_title)) }
        }
        item { RuleStatusCard(uiState.rulePolicyStatus) }
        item(key = "dns_diagnostics") {
            DnsDiagnosticsCard(
                diagnostics = uiState.diagnostics,
                transportStatus = uiState.dnsTransportStatus,
                expanded = diagnosticsExpanded,
                onExpandedChange = { diagnosticsExpanded = it }
            )
        }
        item {
            DisclosureCard(
                stringResource(R.string.dashboard_scope_title),
                stringResource(R.string.dashboard_scope_summary)
            ) {
                Text(stringResource(R.string.dashboard_scope_details), style = MaterialTheme.typography.bodyMedium)
                Text(stringResource(R.string.dashboard_scope_limitations), style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
    deleteCandidate?.let { server ->
        AlertDialog(
            onDismissRequest = { deleteCandidate = null },
            title = { Text(stringResource(R.string.dashboard_delete_dns_title)) },
            text = { Text(stringResource(R.string.dashboard_delete_dns_message, server.name)) },
            confirmButton = {
                TextButton(onClick = { deleteCandidate = null; onDeleteDns(server) }) {
                    Text(stringResource(R.string.dashboard_delete), color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteCandidate = null }) { Text(stringResource(R.string.dashboard_keep)) }
            }
        )
    }
}

private fun openVpnSettings(context: Context) {
    try {
        context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(context, context.getString(R.string.dashboard_vpn_settings_not_found), Toast.LENGTH_LONG).show()
    }
}

@Composable
private fun DnsServerCard(
    server: DnsServer, isActive: Boolean, onSelect: () -> Unit,
    onSetPlaintextFallback: (Boolean) -> Unit, onDelete: () -> Unit
) {
    val localizedResources = LocalResources.current
    val isSystemResolver = server.resolverMode == DnsResolverMode.SYSTEM
    val canSelect = !isSystemResolver || Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
    OutlinedCard(
        border = androidx.compose.foundation.BorderStroke(
            if (isActive) 2.dp else 1.dp,
            if (isActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant
        ),
        colors = CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth().testTag("dns_server_card_${server.id}")
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Row(
                Modifier.weight(1f).selectable(selected = isActive, enabled = canSelect, role = Role.RadioButton, onClick = onSelect)
                    .padding(12.dp).testTag("select_dns_${server.id}"),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                RadioButton(selected = isActive, onClick = null, enabled = canSelect)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        if (isSystemResolver) stringResource(R.string.resolver_system_dns) else server.name,
                        style = MaterialTheme.typography.titleSmall
                    )
                    if (isSystemResolver) {
                        Text(stringResource(R.string.dashboard_system_resolver_description),
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (!canSelect) {
                            Text(stringResource(R.string.dashboard_android_10_required), style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.tertiary)
                        }
                    } else {
                        Text(buildString { append(server.primaryIp); server.secondaryIp?.let { append(" · "); append(it) } },
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (isActive || server.isCustom) {
                        Text(
                            if (isActive) stringResource(R.string.dashboard_selected)
                            else stringResource(R.string.dashboard_custom_dns),
                            style = MaterialTheme.typography.labelMedium,
                            color = if (isActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            if (server.isCustom) {
                IconButton(onClick = onDelete, modifier = Modifier.testTag("delete_dns_${server.id}")) {
                    Icon(
                        Icons.Default.DeleteOutline,
                        contentDescription = stringResource(R.string.dashboard_delete_dns_accessibility, server.name)
                    )
                }
            }
        }
        if (isActive && !isSystemResolver) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Row(
                Modifier.fillMaxWidth().toggleable(value = server.allowPlaintextFallback, role = Role.Switch, onValueChange = onSetPlaintextFallback)
                    .padding(16.dp).testTag("dns_plaintext_fallback_${server.id}"),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(stringResource(R.string.dashboard_plaintext_fallback_title), style = MaterialTheme.typography.titleSmall)
                    Text(if (server.allowPlaintextFallback) stringResource(R.string.dashboard_plaintext_fallback_enabled)
                        else stringResource(R.string.dashboard_plaintext_fallback_disabled),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(checked = server.allowPlaintextFallback, onCheckedChange = null)
            }
            var showEndpoints by rememberSaveable(server.id) { mutableStateOf(false) }
            TextButton(
                onClick = { showEndpoints = !showEndpoints },
                modifier = Modifier.padding(horizontal = 8.dp).testTag("dns_endpoint_details_" + server.id).semantics {
                    stateDescription = if (showEndpoints) {
                        localizedResources.getString(R.string.dashboard_expanded)
                    } else {
                        localizedResources.getString(R.string.dashboard_collapsed)
                    }
                }
            ) {
                Text(
                    if (showEndpoints) stringResource(R.string.dashboard_collapse_connection_settings)
                    else stringResource(R.string.dashboard_view_connection_settings)
                )
            }
            if (showEndpoints) {
                val endpoints = listOfNotNull(
                    DohEndpointConfiguration.endpoint(server.primaryDohUrl, server.primaryDohBootstrapIps, server.primaryIp)
                        ?.let { stringResource(R.string.dashboard_primary_endpoint_label) to it },
                    DohEndpointConfiguration.endpoint(
                        server.secondaryDohUrl, server.secondaryDohBootstrapIps, server.secondaryIp.orEmpty()
                    )?.let { stringResource(R.string.dashboard_backup_endpoint_label) to it }
                )
                val distinctEndpoints = endpoints.distinctBy { (_, endpoint) -> endpoint.url to endpoint.bootstrapAddresses }
                val sharesEndpoint = endpoints.size > 1 && distinctEndpoints.size == 1
                Column(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (distinctEndpoints.isEmpty()) {
                        Text(
                            if (server.allowPlaintextFallback) stringResource(R.string.dashboard_plain_dns_unconfigured)
                            else stringResource(R.string.dashboard_encrypted_dns_unconfigured),
                            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.tertiary
                        )
                    }
                    if (sharesEndpoint) {
                        Text(stringResource(R.string.dashboard_shared_doh), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    distinctEndpoints.forEach { (label, endpoint) ->
                        val endpointText = if (sharesEndpoint) {
                            stringResource(R.string.dashboard_doh_endpoint, endpoint.url)
                        } else if (label == stringResource(R.string.dashboard_primary_endpoint_label)) {
                            stringResource(R.string.dashboard_primary_doh_endpoint, endpoint.url)
                        } else {
                            stringResource(R.string.dashboard_backup_doh_endpoint, endpoint.url)
                        }
                        Text(endpointText, style = MaterialTheme.typography.bodySmall)
                        if (endpoint.bootstrapAddresses.isNotEmpty()) {
                            Text(
                                stringResource(R.string.dashboard_connection_addresses, endpoint.bootstrapAddresses.joinToString(" · ")),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DisclosureCard(
    title: String,
    summary: String,
    modifier: Modifier = Modifier,
    expanded: Boolean? = null,
    onExpandedChange: ((Boolean) -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val localizedResources = LocalResources.current
    var internalExpanded by rememberSaveable { mutableStateOf(false) }
    val isExpanded = expanded ?: internalExpanded
    val updateExpanded: (Boolean) -> Unit = { value ->
        if (onExpandedChange == null) internalExpanded = value else onExpandedChange(value)
    }
    Card(modifier = Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Row(
            modifier.fillMaxWidth().clickable(role = Role.Button) { updateExpanded(!isExpanded) }
                .semantics {
                    stateDescription = if (isExpanded) {
                        localizedResources.getString(R.string.dashboard_expanded)
                    } else {
                        localizedResources.getString(R.string.dashboard_collapsed)
                    }
                }.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.semantics { heading() })
                Text(summary, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Icon(if (isExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore, contentDescription = null)
        }
        if (isExpanded) {
            Column(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp), content = content)
        }
    }
}

@Composable
private fun DnsDiagnosticsCard(
    diagnostics: DnsDiagnosticsSnapshot,
    transportStatus: DnsTransportStatus,
    expanded: Boolean,
    onExpandedChange: (Boolean) -> Unit
) {
    val localizedResources = LocalResources.current
    var showAdvanced by rememberSaveable { mutableStateOf(false) }
    DisclosureCard(
        stringResource(R.string.dashboard_diagnostics_title),
        stringResource(R.string.dashboard_diag_summary, diagnostics.resolved, diagnostics.blocked, diagnostics.failed),
        Modifier.testTag("dns_diagnostics_card"),
        expanded = expanded,
        onExpandedChange = onExpandedChange
    ) {
        val settled = diagnostics.resolved + diagnostics.blocked + diagnostics.failed + diagnostics.rejected
        val successPercent = if (settled == 0L) {
            null
        } else {
            (diagnostics.resolved + diagnostics.blocked) * 100.0 / settled
        }
        Text(
            if (successPercent == null) {
                stringResource(R.string.dashboard_diag_no_results)
            } else {
                stringResource(
                    R.string.dashboard_diag_success_rate,
                    String.format(java.util.Locale.ROOT, "%.1f", successPercent),
                    settled
                )
            },
            style = MaterialTheme.typography.bodyMedium
        )
        Text(
            if (
                diagnostics.latency.sampleCount == 0 ||
                diagnostics.latency.p50Millis == null ||
                diagnostics.latency.p95Millis == null
            ) {
                stringResource(R.string.dashboard_diag_latency_empty)
            } else {
                stringResource(
                    R.string.dashboard_diag_latency_summary,
                    diagnostics.latency.sampleCount,
                    requireNotNull(diagnostics.latency.p50Millis),
                    requireNotNull(diagnostics.latency.p95Millis)
                )
            },
            style = MaterialTheme.typography.bodyMedium
        )
        Text(
            stringResource(R.string.dashboard_diag_cache_summary, diagnostics.cacheHits, diagnostics.coalesced, diagnostics.pending),
            style = MaterialTheme.typography.bodyMedium
        )
        TextButton(
            onClick = { showAdvanced = !showAdvanced },
            modifier = Modifier.heightIn(min = 48.dp).testTag("toggle_advanced_diagnostics")
        ) {
            Text(
                if (showAdvanced) stringResource(R.string.dashboard_toggle_advanced_hide)
                else stringResource(R.string.dashboard_toggle_advanced_show)
            )
        }
        if (showAdvanced) {
            listOf(
                stringResource(R.string.dashboard_transport_latest_prefix, transportStatus.technicalDisplayText(localizedResources)),
                stringResource(R.string.dashboard_diag_advanced_received, diagnostics.received, diagnostics.rejected, diagnostics.overloaded),
                stringResource(R.string.dashboard_diag_advanced_transport, diagnostics.dohCallsQueued, diagnostics.udpAttempts, diagnostics.tcpAttempts),
                stringResource(R.string.dashboard_diag_advanced_udp_retry, diagnostics.fallbackAttempts, diagnostics.udpRetryAttempts),
                stringResource(R.string.dashboard_diag_advanced_udp_answers, diagnostics.primaryUdpAnswers, diagnostics.secondaryUdpAnswers),
                stringResource(R.string.dashboard_diag_advanced_udp_timeouts, diagnostics.primaryUdpTimeouts, diagnostics.secondaryUdpTimeouts, diagnostics.primaryUdpDeferredToBackup),
                stringResource(R.string.dashboard_diag_advanced_pending, diagnostics.pending, diagnostics.peakPending),
                stringResource(R.string.dashboard_diag_advanced_system_dns, diagnostics.systemAttempts)
            ).forEach {
                Text(
                    it,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            diagnostics.upstreamDnssec?.let { observation ->
                val transportLabel = when (observation.transport) {
                    DnsTransportStatus.ENCRYPTED_HTTPS -> stringResource(R.string.dashboard_dnssec_route_doh)
                    DnsTransportStatus.PLAINTEXT_UDP -> stringResource(R.string.dashboard_dnssec_route_udp)
                    DnsTransportStatus.PLAINTEXT_TCP -> stringResource(R.string.dashboard_dnssec_route_tcp)
                    DnsTransportStatus.SYSTEM -> stringResource(R.string.dashboard_dnssec_route_system)
                    else -> observation.transport.technicalDisplayText(localizedResources)
                }
                val statusText = when {
                    observation.authenticatedData && observation.transport == DnsTransportStatus.ENCRYPTED_HTTPS -> {
                        stringResource(R.string.dashboard_dnssec_doh_ad_set)
                    }
                    observation.authenticatedData && observation.transport == DnsTransportStatus.SYSTEM -> {
                        stringResource(R.string.dashboard_dnssec_system_ad_set)
                    }
                    observation.authenticatedData && observation.transport == DnsTransportStatus.PLAINTEXT_UDP -> {
                        stringResource(R.string.dashboard_dnssec_plain_ad_set, stringResource(R.string.dashboard_dnssec_route_udp))
                    }
                    observation.authenticatedData && observation.transport == DnsTransportStatus.PLAINTEXT_TCP -> {
                        stringResource(R.string.dashboard_dnssec_plain_ad_set, stringResource(R.string.dashboard_dnssec_route_tcp))
                    }
                    observation.authenticatedData -> {
                        stringResource(R.string.dashboard_dnssec_unknown_ad_set, observation.transport.technicalDisplayText(localizedResources))
                    }
                    else -> {
                        stringResource(
                            R.string.dashboard_dnssec_ad_not_reported,
                            transportLabel
                        )
                    }
                }
                Text(
                    statusText,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag("dnssec_status")
                )
            }
        }
        Text(
            stringResource(R.string.dashboard_diag_explanation),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun RuleStatusCard(status: RulePolicyStatus) {
    val localizedResources = LocalResources.current
    val summary = when (status.source) {
        RuleBlocklistSource.NOT_LOADED -> stringResource(R.string.dashboard_rules_load_on_start)
        RuleBlocklistSource.BUILT_IN -> stringResource(R.string.dashboard_rules_use_builtin_fallback)
        RuleBlocklistSource.APK_BUNDLED -> listOfNotNull(
            status.sourceName.ifBlank { stringResource(R.string.dashboard_rules_app_included_fallback) },
            status.entryCount?.let { stringResource(R.string.dashboard_rules_count, it) },
            status.sourceDate?.takeIf { it.isNotBlank() }?.let { stringResource(R.string.dashboard_source_date, it) }
                ?: stringResource(R.string.dashboard_source_date_unknown)
        ).joinToString(" · ")
        RuleBlocklistSource.PRIVATE_OVERRIDE -> stringResource(R.string.dashboard_rules_use_device_list)
    }
    DisclosureCard(stringResource(R.string.dashboard_rules_title), summary, Modifier.testTag("rule_status_card")) {
        DomainPolicyDiagnostics.details(status).forEach { Text(it.resolve(localizedResources), style = MaterialTheme.typography.bodySmall) }
        val sourceNote = when (status.source) {
            RuleBlocklistSource.APK_BUNDLED -> stringResource(R.string.dashboard_rules_apk_note)
            RuleBlocklistSource.PRIVATE_OVERRIDE -> stringResource(R.string.dashboard_rules_private_note)
            RuleBlocklistSource.BUILT_IN -> stringResource(R.string.dashboard_rules_builtin_note)
            RuleBlocklistSource.NOT_LOADED -> null
        }
        sourceNote?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.testTag("rule_source_note")) }
    }
}

@Composable
private fun RulePolicyWarning(status: RulePolicyStatus) {
    val localizedResources = LocalResources.current
    Surface(
        color = MaterialTheme.colorScheme.tertiaryContainer,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth().testTag("rule_policy_warning").semantics { liveRegion = LiveRegionMode.Polite }
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.dashboard_rules_warning_title), style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onTertiaryContainer)
            status.degradationReason?.let {
                Text(
                    stringResource(R.string.dashboard_rules_fallback_reason, it.resolve(localizedResources)),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onTertiaryContainer
                )
            }
            status.reloadError?.let {
                Text(stringResource(R.string.dashboard_rules_reload_warning), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onTertiaryContainer)
            }
            if (status.publicSuffixStatus is PublicSuffixResolverStatus.Rejected) {
                Text(stringResource(R.string.dashboard_public_suffix_warning), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onTertiaryContainer)
            }
        }
    }
}

@Composable
fun AddDnsDialog(
    onDismiss: () -> Unit,
    onConfirm: suspend (String, String, String?, Boolean, String?, String?, String?, String?) -> String?
) {
    val localizedResources = LocalResources.current
    var name by rememberSaveable { mutableStateOf("") }
    var primaryIp by rememberSaveable { mutableStateOf("") }
    var secondaryIp by rememberSaveable { mutableStateOf("") }
    var allowPlaintextFallback by rememberSaveable { mutableStateOf(false) }
    var primaryDohUrl by rememberSaveable { mutableStateOf("") }
    var primaryBootstrapIps by rememberSaveable { mutableStateOf("") }
    var secondaryDohUrl by rememberSaveable { mutableStateOf("") }
    var secondaryBootstrapIps by rememberSaveable { mutableStateOf("") }
    var attempted by rememberSaveable { mutableStateOf(false) }
    var saveError by remember { mutableStateOf<String?>(null) }
    var isSaving by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val formScrollState = rememberScrollState()
    val nameError = if (attempted && name.isBlank()) stringResource(R.string.dashboard_dns_name_required) else null
    val primaryError = if (attempted && !isIpLiteral(primaryIp.trim())) stringResource(R.string.dashboard_ip_invalid) else null
    val secondaryError = if (attempted && secondaryIp.isNotBlank() && !isIpLiteral(secondaryIp.trim())) {
        stringResource(R.string.dashboard_ip_invalid)
    } else null
    val primaryDohError = if (attempted) DohEndpointConfiguration.validationError(primaryDohUrl, primaryBootstrapIps, !allowPlaintextFallback) else null
    val secondaryDohError = if (attempted) DohEndpointConfiguration.validationError(secondaryDohUrl, secondaryBootstrapIps, !allowPlaintextFallback) else null
    AlertDialog(
        modifier = Modifier.imePadding().semantics { testTagsAsResourceId = true },
        properties = DialogProperties(decorFitsSystemWindows = false),
        onDismissRequest = { if (!isSaving) onDismiss() },
        title = { Text(stringResource(R.string.dashboard_add_resolver_title)) },
        text = {
            Column(Modifier.fillMaxWidth().heightIn(max = 480.dp).testTag("dialog_dns_form").verticalScroll(formScrollState), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                saveError?.let {
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.testTag("dialog_dns_save_error"))
                }
                DnsFormField(
                    name,
                    { name = it; saveError = null },
                    stringResource(R.string.dashboard_resolver_name_label),
                    stringResource(R.string.dashboard_resolver_name_placeholder),
                    nameError,
                    isSaving,
                    "dialog_dns_name_input"
                )
                Row(
                    Modifier.fillMaxWidth().testTag("dialog_plaintext_fallback_switch")
                        .toggleable(value = allowPlaintextFallback, enabled = !isSaving, role = Role.Switch) { allowPlaintextFallback = it; saveError = null },
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(stringResource(R.string.dashboard_plaintext_fallback_title), style = MaterialTheme.typography.titleSmall)
                        Text(if (allowPlaintextFallback) stringResource(R.string.dashboard_plaintext_fallback_enabled)
                            else stringResource(R.string.dashboard_plaintext_fallback_disabled),
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = allowPlaintextFallback, onCheckedChange = null, enabled = !isSaving)
                }
                Text(stringResource(R.string.dashboard_dns_addresses_help),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                DnsFormField(
                    primaryIp, { primaryIp = it; saveError = null },
                    stringResource(R.string.dashboard_dns_primary_label),
                    stringResource(R.string.dashboard_dns_primary_placeholder),
                    primaryError, isSaving, "dialog_dns_primary_input", KeyboardType.Ascii
                )
                DnsFormField(
                    secondaryIp, { secondaryIp = it; saveError = null },
                    stringResource(R.string.dashboard_dns_backup_optional_label),
                    stringResource(R.string.dashboard_dns_backup_placeholder),
                    secondaryError, isSaving, "dialog_dns_secondary_input", KeyboardType.Ascii
                )
                Text(stringResource(R.string.dashboard_doh_optional_title), style = MaterialTheme.typography.titleSmall)
                Text(stringResource(R.string.dashboard_doh_provider_help),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                DnsFormField(
                    primaryDohUrl, { primaryDohUrl = it; saveError = null },
                    stringResource(R.string.dashboard_primary_doh_label),
                    stringResource(R.string.dashboard_primary_doh_placeholder),
                    primaryDohError?.let { stringResource(it) }, isSaving, "dialog_dns_doh_input", KeyboardType.Uri
                )
                DnsFormField(
                    primaryBootstrapIps, { primaryBootstrapIps = it; saveError = null },
                    stringResource(R.string.dashboard_primary_bootstrap_label),
                    stringResource(R.string.dashboard_primary_bootstrap_placeholder),
                    null, isSaving, "dialog_dns_bootstrap_input"
                )
                Text(stringResource(R.string.dashboard_bootstrap_help),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                DnsFormField(
                    secondaryDohUrl, { secondaryDohUrl = it; saveError = null },
                    stringResource(R.string.dashboard_backup_doh_label),
                    stringResource(R.string.dashboard_backup_doh_placeholder),
                    secondaryDohError?.let { stringResource(it) }, isSaving, "dialog_dns_secondary_doh_input", KeyboardType.Uri
                )
                DnsFormField(
                    secondaryBootstrapIps, { secondaryBootstrapIps = it; saveError = null },
                    stringResource(R.string.dashboard_backup_bootstrap_label),
                    stringResource(R.string.dashboard_backup_bootstrap_placeholder),
                    null, isSaving, "dialog_dns_secondary_bootstrap_input"
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = !isSaving, modifier = Modifier.heightIn(min = 48.dp).testTag("dialog_confirm_button"),
                onClick = {
                    if (isSaving) return@TextButton
                    attempted = true
                    if (name.isBlank() || !isIpLiteral(primaryIp.trim()) ||
                        (secondaryIp.isNotBlank() && !isIpLiteral(secondaryIp.trim())) ||
                        DohEndpointConfiguration.validationError(primaryDohUrl, primaryBootstrapIps, !allowPlaintextFallback) != null ||
                        DohEndpointConfiguration.validationError(secondaryDohUrl, secondaryBootstrapIps, !allowPlaintextFallback) != null
                    ) {
                        saveError = localizedResources.getString(R.string.dashboard_form_check_fields)
                        scope.launch { formScrollState.scrollTo(0) }
                        return@TextButton
                    }
                    if (!allowPlaintextFallback && !DohEndpointConfiguration.hasUsableEncryptedEndpoint(
                        primaryIp.trim(), secondaryIp.trim().takeIf(String::isNotEmpty),
                        primaryDohUrl.trim().takeIf(String::isNotEmpty), primaryBootstrapIps.trim(),
                        secondaryDohUrl.trim().takeIf(String::isNotEmpty), secondaryBootstrapIps.trim()
                    )) {
                        saveError = localizedResources.getString(R.string.dashboard_form_configure_doh)
                        scope.launch { formScrollState.scrollTo(0) }
                        return@TextButton
                    }
                    isSaving = true
                    saveError = null
                    scope.launch {
                        try {
                            saveError = onConfirm(name.trim(), primaryIp.trim(), secondaryIp.trim().takeIf(String::isNotEmpty),
                                allowPlaintextFallback, primaryDohUrl.trim().takeIf(String::isNotEmpty),
                                primaryBootstrapIps.trim().takeIf(String::isNotEmpty),
                                secondaryDohUrl.trim().takeIf(String::isNotEmpty), secondaryBootstrapIps.trim().takeIf(String::isNotEmpty))
                            if (saveError == null) onDismiss() else formScrollState.scrollTo(0)
                        } catch (cancelled: CancellationException) { throw cancelled }
                        catch (exception: Exception) {
                            saveError = localizedResources.getString(R.string.dashboard_form_save_failed)
                            formScrollState.scrollTo(0)
                        }
                        finally { isSaving = false }
                    }
                }
            ) {
                Text(if (isSaving) stringResource(R.string.dashboard_saving) else stringResource(R.string.dashboard_add))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !isSaving, modifier = Modifier.heightIn(min = 48.dp).testTag("dialog_cancel_button")) {
                Text(stringResource(R.string.dashboard_cancel))
            }
        }
    )
}

@Composable
private fun DnsFormField(
    value: String, onValueChange: (String) -> Unit, label: String, placeholder: String,
    error: String?, isSaving: Boolean, tag: String, keyboardType: KeyboardType = KeyboardType.Text
) {
    OutlinedTextField(
        value = value, onValueChange = onValueChange, label = { Text(label) }, placeholder = { Text(placeholder) },
        enabled = !isSaving, isError = error != null, supportingText = error?.let { { Text(it) } },
        singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        modifier = Modifier.fillMaxWidth().testTag(tag)
    )
}
