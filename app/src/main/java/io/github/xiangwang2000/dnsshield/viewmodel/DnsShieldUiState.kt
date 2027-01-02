package io.github.xiangwang2000.dnsshield.viewmodel

import io.github.xiangwang2000.dnsshield.blocking.RulePolicyStatus
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.service.DnsDecisionEvent
import io.github.xiangwang2000.dnsshield.service.DnsDiagnosticsSnapshot
import io.github.xiangwang2000.dnsshield.service.DnsTransportStatus
import io.github.xiangwang2000.dnsshield.service.UnderlyingNetworkConnectivity
import io.github.xiangwang2000.dnsshield.service.VpnLifecycleState

data class AppInfo(
    val packageName: String,
    val appName: String,
    val isBypassed: Boolean,
    val hasLauncherEntry: Boolean = true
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
    val protectionErrorMessageResource: Int? = null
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
