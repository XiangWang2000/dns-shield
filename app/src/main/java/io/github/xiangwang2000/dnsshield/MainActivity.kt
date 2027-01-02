package io.github.xiangwang2000.dnsshield

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.xiangwang2000.dnsshield.ui.AppUpdateAction
import io.github.xiangwang2000.dnsshield.ui.DnsBackupDialog
import io.github.xiangwang2000.dnsshield.service.DnsVpnService
import io.github.xiangwang2000.dnsshield.ui.theme.*
import io.github.xiangwang2000.dnsshield.viewmodel.DnsVpnViewModel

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
                        modifier = Modifier.padding(innerPadding).consumeWindowInsets(innerPadding),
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
                logWarning("MainActivity", "Failed to clear AppIconCache", e)
            }
        }
    }
}

@Composable
fun DnsShieldDashboard(
    modifier: Modifier = Modifier,
    viewModel: DnsVpnViewModel = viewModel(),
    prepareVpn: (Context) -> Intent? = VpnService::prepare,
    headerAction: (@Composable () -> Unit)? = null
) {
    val context = LocalContext.current
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    var showBackup by rememberSaveable { mutableStateOf(false) }

    val handleToggleVpn = rememberVpnToggleAction(
        context = context,
        lifecycleState = uiState.vpnLifecycleState,
        viewModel = viewModel,
        prepareVpn = prepareVpn
    )

    DnsShieldScreen(
        uiState = uiState,
        onToggleVpn = handleToggleVpn,
        onToggleBlockingPause = viewModel::toggleBlockingPause,
        onSelectDns = viewModel::selectDnsServer,
        onAddCustomDns = viewModel::addCustomDnsServer,
        onDeleteDns = viewModel::deleteDnsServer,
        onSetPlaintextFallback = viewModel::setPlaintextFallback,
        onSearchChange = viewModel::setSearchQuery,
        onToggleBypass = viewModel::toggleAppBypass,
        onInfoCardDismiss = { viewModel.setInfoCardVisible(false) },
        onInfoCardRestore = { viewModel.setInfoCardVisible(true) },
        onClearLogs = viewModel::clearVpnLogs,
        onRestartVpn = { viewModel.restartVpn(context) },
        onRetryRules = viewModel::requestDomainPolicyReload,
        onLoadAppsIfNeeded = viewModel::refreshInstalledAppsIfNeeded,
        onRetryLoadApps = viewModel::refreshInstalledApps,
        onDomainRuleSearchChange = viewModel::setDomainRuleSearchQuery,
        onSaveDomainRule = viewModel::saveDomainRule,
        onDeleteDomainRule = viewModel::deleteDomainRule,
        onAllowBlockedDomain = viewModel::allowBlockedDomain,
        onUndoDomainRule = viewModel::undoDomainRule,
        onDismissResolverNotice = viewModel::dismissResolverNotice,
        onAcknowledgeAlwaysOnVpnReminder = viewModel::acknowledgeAlwaysOnVpnReminder,
        headerAction = headerAction,
        onOpenBackup = { showBackup = true },
        localBlocklists = viewModel.localBlocklists,
        modifier = modifier
    )
    if (showBackup) {
        DnsBackupDialog(viewModel.backupController, onClose = { showBackup = false })
    }
}
