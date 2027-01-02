package io.github.xiangwang2000.dnsshield

import android.os.Build
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyDiagnostics
import io.github.xiangwang2000.dnsshield.blocking.PublicSuffixResolverStatus
import io.github.xiangwang2000.dnsshield.blocking.RuleBlocklistSource
import io.github.xiangwang2000.dnsshield.blocking.RulePolicyStatus
import io.github.xiangwang2000.dnsshield.data.DnsResolverMode
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.service.DnsDiagnosticsSnapshot
import io.github.xiangwang2000.dnsshield.service.DnsTransportStatus
import io.github.xiangwang2000.dnsshield.service.DohEndpointConfiguration
import io.github.xiangwang2000.dnsshield.service.technicalDisplayText

@Composable
internal fun DnsServerCard(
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
internal fun DisclosureCard(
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
internal fun DnsDiagnosticsCard(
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
internal fun RuleStatusCard(status: RulePolicyStatus) {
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
internal fun RulePolicyWarning(status: RulePolicyStatus, onRetry: (() -> Unit)?) {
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
            if (status.reloadError != null && onRetry != null) {
                TextButton(onClick = onRetry, modifier = Modifier.testTag("retry_rule_reload")) {
                    Text(stringResource(R.string.dashboard_rules_retry))
                }
            }
            if (status.publicSuffixStatus is PublicSuffixResolverStatus.Rejected) {
                Text(stringResource(R.string.dashboard_public_suffix_warning), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onTertiaryContainer)
            }
        }
    }
}
