package io.github.xiangwang2000.dnsshield

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.core.app.NotificationManagerCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import io.github.xiangwang2000.dnsshield.blocking.PublicSuffixResolverStatus
import io.github.xiangwang2000.dnsshield.data.DnsResolverMode
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.service.DnsTransportStatus
import io.github.xiangwang2000.dnsshield.service.VPN_NOTIFICATION_CHANNEL_ID
import io.github.xiangwang2000.dnsshield.service.VpnLifecycleState
import io.github.xiangwang2000.dnsshield.service.displayText
import io.github.xiangwang2000.dnsshield.viewmodel.DnsShieldUiState
import kotlinx.coroutines.launch

private fun vpnNotificationsEnabled(context: android.content.Context): Boolean {
    if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) return false
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return true
    val manager = context.getSystemService(NotificationManager::class.java) ?: return true
    val channel = manager.getNotificationChannel(VPN_NOTIFICATION_CHANNEL_ID) ?: return true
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
                        .onFailure { logWarning("MainActivity", "Could not open notification settings") }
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
    onRetryRules: () -> Unit,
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
                protectionErrorMessageResource = uiState.protectionErrorMessageResource
            )
        }
        if (showPermissionNotice) {
            item { NotificationPermissionNotice() }
        }
        if (showRulePolicyWarning) item { RulePolicyWarning(uiState.rulePolicyStatus, if (isRunning) onRetryRules else null) }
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
        if (server.id == uiState.activeDnsServer?.id) {
            AlertDialog(
                onDismissRequest = { deleteCandidate = null },
                title = { Text(stringResource(R.string.dashboard_active_dns_title)) },
                text = { Text(stringResource(R.string.dashboard_active_dns_message, server.name)) },
                confirmButton = {
                    TextButton(onClick = { deleteCandidate = null }) {
                        Text(stringResource(R.string.dashboard_dismiss))
                    }
                }
            )
            return@let
        }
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
