package io.github.xiangwang2000.dnsshield

import android.os.SystemClock
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import io.github.xiangwang2000.dnsshield.service.UnderlyingNetworkConnectivity
import io.github.xiangwang2000.dnsshield.service.VpnLifecycleState
import kotlinx.coroutines.delay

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
