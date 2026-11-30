package io.github.xiangwang2000.dnsshield.service

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.SystemClock
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import io.github.xiangwang2000.dnsshield.MainActivity
import io.github.xiangwang2000.dnsshield.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

class DnsVpnTileService : TileService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var stateCollection: Job? = null

    override fun onStartListening() {
        super.onStartListening()
        stateCollection?.cancel()
        stateCollection = serviceScope.launch {
            combine(
                DnsVpnService.lifecycleStateFlow,
                DnsVpnService.blockingPauseUntilElapsedRealtimeFlow
            ) { lifecycleState, pauseUntil ->
                lifecycleState to pauseUntil
            }.collect { (lifecycleState, pauseUntil) ->
                renderTile(lifecycleState, pauseUntil)
            }
        }
    }

    override fun onStopListening() {
        stateCollection?.cancel()
        stateCollection = null
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        val lifecycleState = DnsVpnService.lifecycleStateFlow.value
        if (lifecycleState != VpnLifecycleState.RUNNING &&
            lifecycleState != VpnLifecycleState.STOPPED &&
            lifecycleState != VpnLifecycleState.FAILED
        ) {
            renderCurrentState()
            return
        }

        val action = Runnable { performActionForCurrentState() }
        if (isLocked) {
            unlockAndRun(action)
        } else {
            action.run()
        }
    }

    override fun onDestroy() {
        stateCollection?.cancel()
        stateCollection = null
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun performActionForCurrentState() {
        when (DnsVpnService.lifecycleStateFlow.value) {
            VpnLifecycleState.RUNNING -> DnsVpnService.requestToggleBlockingPause()
            VpnLifecycleState.STOPPED, VpnLifecycleState.FAILED -> openMainActivity()
            VpnLifecycleState.STARTING, VpnLifecycleState.STOPPING -> Unit
        }
        renderCurrentState()
    }

    private fun renderCurrentState() {
        renderTile(
            DnsVpnService.lifecycleStateFlow.value,
            DnsVpnService.blockingPauseUntilElapsedRealtimeFlow.value
        )
    }

    private fun renderTile(
        lifecycleState: VpnLifecycleState,
        pauseUntilElapsedRealtime: Long?
    ) {
        val tile = qsTile ?: return
        val paused = lifecycleState == VpnLifecycleState.RUNNING &&
            pauseUntilElapsedRealtime?.let { it > SystemClock.elapsedRealtime() } == true
        val presentation = when (lifecycleState) {
            VpnLifecycleState.RUNNING -> if (paused) {
                TilePresentation(
                    Tile.STATE_INACTIVE,
                    R.string.quick_settings_tile_paused_title,
                    R.string.quick_settings_tile_paused_subtitle,
                    R.string.quick_settings_tile_paused_description
                )
            } else {
                TilePresentation(
                    Tile.STATE_ACTIVE,
                    R.string.quick_settings_tile_running_title,
                    R.string.quick_settings_tile_running_subtitle,
                    R.string.quick_settings_tile_running_description
                )
            }
            VpnLifecycleState.STOPPED, VpnLifecycleState.FAILED -> TilePresentation(
                Tile.STATE_INACTIVE,
                R.string.quick_settings_tile_off_title,
                R.string.quick_settings_tile_off_subtitle,
                R.string.quick_settings_tile_off_description
            )
            VpnLifecycleState.STARTING -> TilePresentation(
                Tile.STATE_UNAVAILABLE,
                R.string.quick_settings_tile_starting_title,
                R.string.quick_settings_tile_transition_subtitle,
                R.string.quick_settings_tile_starting_description
            )
            VpnLifecycleState.STOPPING -> TilePresentation(
                Tile.STATE_UNAVAILABLE,
                R.string.quick_settings_tile_stopping_title,
                R.string.quick_settings_tile_transition_subtitle,
                R.string.quick_settings_tile_stopping_description
            )
        }

        tile.icon = Icon.createWithResource(this, R.drawable.ic_launcher_monochrome)
        tile.state = presentation.state
        tile.label = getString(presentation.titleRes)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = getString(presentation.subtitleRes)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            tile.contentDescription = getString(presentation.descriptionRes)
        }
        tile.updateTile()
    }

    // The Intent overload is used only on Android versions that predate the PendingIntent overload.
    @SuppressLint("StartActivityAndCollapseDeprecated")
    @Suppress("DEPRECATION")
    private fun openMainActivity() {
        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pendingIntent = PendingIntent.getActivity(
                this,
                0,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            startActivityAndCollapse(pendingIntent)
        } else {
            startActivityAndCollapse(intent)
        }
    }

    private data class TilePresentation(
        val state: Int,
        val titleRes: Int,
        val subtitleRes: Int,
        val descriptionRes: Int
    )
}