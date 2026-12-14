package io.github.xiangwang2000.dnsshield.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import io.github.xiangwang2000.dnsshield.MainActivity
import io.github.xiangwang2000.dnsshield.R

internal const val VPN_NOTIFICATION_CHANNEL_ID = "dns_vpn_channel"
internal const val VPN_NOTIFICATION_ID = 5543

internal fun createVpnNotification(context: Context, content: String): Notification {
    val stopIntent = Intent(context, DnsVpnService::class.java).apply {
        action = DnsVpnService.ACTION_STOP
    }

    val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT

    val stopPendingIntent = PendingIntent.getService(context, 1, stopIntent, flags)

    val mainIntent = Intent(context, MainActivity::class.java)
    val mainPendingIntent = PendingIntent.getActivity(context, 0, mainIntent, flags)

    return NotificationCompat.Builder(context, VPN_NOTIFICATION_CHANNEL_ID)
        .setSmallIcon(android.R.drawable.ic_lock_lock) // Standard lock icon
        .setContentTitle(context.getString(R.string.vpn_notification_title))
        .setContentText(content)
        .setOngoing(true)
        .setPriority(NotificationCompat.PRIORITY_LOW)
        .setContentIntent(mainPendingIntent)
        .addAction(android.R.drawable.ic_media_pause, context.getString(R.string.vpn_notification_stop), stopPendingIntent)
        .build()
}

internal fun createVpnNotificationChannel(context: Context) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        val channel = NotificationChannel(
            VPN_NOTIFICATION_CHANNEL_ID,
            context.getString(R.string.app_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = context.getString(R.string.vpn_channel_description)
        }
        val manager = context.getSystemService(NotificationManager::class.java)
        manager?.createNotificationChannel(channel)
    }
}

internal fun Context.vpnNotificationText(
    state: VpnLifecycleState,
    paused: Boolean,
    connectivity: UnderlyingNetworkConnectivity?
): String = when (state) {
    VpnLifecycleState.STOPPED -> getString(R.string.vpn_notification_stopped)
    VpnLifecycleState.STARTING -> getString(R.string.vpn_notification_starting)
    VpnLifecycleState.RUNNING -> if (paused) {
        getString(R.string.vpn_notification_paused)
    } else {
        when (connectivity) {
            UnderlyingNetworkConnectivity.OFFLINE -> getString(R.string.vpn_notification_offline)
            UnderlyingNetworkConnectivity.UNKNOWN -> getString(R.string.vpn_notification_confirming)
            UnderlyingNetworkConnectivity.CONNECTING -> getString(R.string.vpn_notification_connecting)
            UnderlyingNetworkConnectivity.CAPTIVE_PORTAL -> getString(R.string.vpn_notification_portal)
            UnderlyingNetworkConnectivity.ONLINE, null -> getString(R.string.vpn_notification_running)
        }
    }
    VpnLifecycleState.STOPPING -> getString(R.string.vpn_notification_stopping)
    VpnLifecycleState.FAILED -> getString(R.string.vpn_notification_failed)
}

internal fun Context.networkStatusMessage(
    primary: String,
    state: UnderlyingNetworkSnapshot,
    generation: Long,
    dnsStateFenced: Boolean,
    recoveryMeasurement: NetworkRecoveryMeasurement?
): String {
    val recovery = if (dnsStateFenced) {
        getString(R.string.vpn_network_cache_reset)
    } else {
        ""
    }
    val retainedResolver = getString(R.string.vpn_network_resolver_retained, primary.ifBlank { getString(R.string.resolver_system_dns) })
    return when (state.connectivity) {
        UnderlyingNetworkConnectivity.OFFLINE ->
            getString(R.string.vpn_network_offline, recovery, retainedResolver)
        UnderlyingNetworkConnectivity.UNKNOWN ->
            getString(R.string.vpn_network_confirming, recovery, retainedResolver)
        UnderlyingNetworkConnectivity.CONNECTING ->
            getString(R.string.vpn_network_connecting, recovery, retainedResolver)
        UnderlyingNetworkConnectivity.CAPTIVE_PORTAL ->
            getString(R.string.vpn_network_portal, recovery, retainedResolver)
        UnderlyingNetworkConnectivity.ONLINE ->
            if (recoveryMeasurement != null) {
                val measurement = recoveryMeasurement.let { result ->
                    val duration = result.durationMillis?.let { getString(R.string.vpn_network_recovery_duration, it) } ?: ""
                    getString(R.string.vpn_network_failures_during_recovery, duration, result.failedQueryCount)
                }
                getString(R.string.vpn_network_recovered, generation, measurement, recovery, retainedResolver)
            } else {
                getString(R.string.vpn_network_online, retainedResolver)
            }
    }
}
