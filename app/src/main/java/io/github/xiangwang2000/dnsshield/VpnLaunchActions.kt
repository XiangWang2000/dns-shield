package io.github.xiangwang2000.dnsshield

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalResources
import androidx.core.content.ContextCompat
import io.github.xiangwang2000.dnsshield.service.VpnLifecycleState
import io.github.xiangwang2000.dnsshield.viewmodel.DnsVpnViewModel

internal fun requiresNotificationPermission(sdkInt: Int, permissionGranted: Boolean): Boolean =
    sdkInt >= Build.VERSION_CODES.TIRAMISU && !permissionGranted

@Composable
internal fun rememberVpnToggleAction(
    context: Context,
    lifecycleState: VpnLifecycleState,
    viewModel: DnsVpnViewModel,
    prepareVpn: (Context) -> Intent?
): () -> Unit {
    val localizedResources = LocalResources.current
    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
        onResult = { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                // startVpn rechecks the service lifecycle when consent returns.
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
            logError("MainActivity", "Failed to prepare/launch VPN service", e)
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

    val handleToggleVpn = {
        when (lifecycleState) {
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
    return handleToggleVpn
}
