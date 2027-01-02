package io.github.xiangwang2000.dnsshield

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.service.VpnLifecycleState
import io.github.xiangwang2000.dnsshield.ui.AddDnsDialog
import io.github.xiangwang2000.dnsshield.ui.DomainRulesTab
import io.github.xiangwang2000.dnsshield.ui.ExemptAppsTab
import io.github.xiangwang2000.dnsshield.ui.LogsTab
import io.github.xiangwang2000.dnsshield.viewmodel.CustomDnsServerInput
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleSaveResult
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleUndoToken
import io.github.xiangwang2000.dnsshield.viewmodel.DnsShieldUiState
import io.github.xiangwang2000.dnsshield.viewmodel.LocalBlocklistController

@Composable
internal fun DnsShieldScreen(
    uiState: DnsShieldUiState,
    onToggleVpn: () -> Unit,
    onSelectDns: (Int) -> Unit,
    onAddCustomDns: suspend (CustomDnsServerInput) -> String?,
    onDeleteDns: (DnsServer) -> Unit,
    onSetPlaintextFallback: (DnsServer, Boolean) -> Unit,
    onSearchChange: (String) -> Unit,
    onToggleBypass: (String, String, Boolean) -> Unit,
    onInfoCardDismiss: () -> Unit,
    onInfoCardRestore: () -> Unit,
    onClearLogs: () -> Unit,
    onRestartVpn: () -> Unit,
    onRetryRules: () -> Unit,
    onLoadAppsIfNeeded: () -> Unit,
    onDomainRuleSearchChange: (String) -> Unit,
    onSaveDomainRule: suspend (String, DomainRuleAction, Boolean, String?) -> DomainRuleSaveResult,
    onDeleteDomainRule: suspend (UserDomainRuleEntity) -> Boolean,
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
                            onRetryRules = onRetryRules,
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

private fun openVpnSettings(context: Context) {
    try {
        context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(context, context.getString(R.string.dashboard_vpn_settings_not_found), Toast.LENGTH_LONG).show()
    }
}
