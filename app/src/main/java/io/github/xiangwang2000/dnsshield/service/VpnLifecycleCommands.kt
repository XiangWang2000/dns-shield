package io.github.xiangwang2000.dnsshield.service

import android.os.ParcelFileDescriptor
import kotlinx.coroutines.Deferred

internal sealed class LifecycleCommand {
    data class Start(
        val startId: Int,
        val requestGeneration: Long,
        val intentWrite: VpnUserIntentWrite? = null
    ) : LifecycleCommand()
    data class Stop(
        val startId: Int,
        val intentWrite: VpnUserIntentWrite,
        val revoked: Boolean = false
    ) : LifecycleCommand()
    data class Restart(val startId: Int, val requestGeneration: Long) : LifecycleCommand()
    data class UpdateDns(
        val startId: Int,
        val command: ResolverUpdateCommand,
        val queueBarrier: Deferred<Unit>
    ) : LifecycleCommand()
    data class ReloadDomainPolicy(val startId: Int) : LifecycleCommand()
    data class NetworkAddressConflict(
        val callbackToken: Long,
        val networkId: Long?, // Null requests a fresh check of the physical default.
        val vpnTunnelIpv4Overlap: Boolean = false
    ) : LifecycleCommand()
    data class TunnelEnded(
        val generation: Long,
        val descriptor: ParcelFileDescriptor,
        val failure: String?
    ) : LifecycleCommand()
}

internal enum class LifecycleKey {
    START, SYSTEM_START, STOP, REVOKE, RESTART, UPDATE_DNS, RELOAD, ADDRESS, TUNNEL_ENDED
}

// Only compact at capacity. The intent writer already owns staged writes, and only
// the newest start generation can establish a tunnel. Preserve shutdown and revoke
// separately, even when a newer start is waiting behind them.
internal fun lifecycleMailbox(capacity: Int = 64) = VpnLifecycleMailbox<LifecycleCommand, LifecycleKey>(
    capacity = capacity,
    keys = LifecycleKey.entries.toSet(),
    keyOf = { command ->
        when (command) {
            is LifecycleCommand.Start -> if (command.intentWrite == null) LifecycleKey.SYSTEM_START else LifecycleKey.START
            is LifecycleCommand.Stop -> if (command.revoked) LifecycleKey.REVOKE else LifecycleKey.STOP
            is LifecycleCommand.Restart -> LifecycleKey.RESTART
            is LifecycleCommand.UpdateDns -> LifecycleKey.UPDATE_DNS
            is LifecycleCommand.ReloadDomainPolicy -> LifecycleKey.RELOAD
            is LifecycleCommand.NetworkAddressConflict -> LifecycleKey.ADDRESS
            is LifecycleCommand.TunnelEnded -> LifecycleKey.TUNNEL_ENDED
        }
    },
    mergeOnSaturation = mapOf(
        LifecycleKey.UPDATE_DNS to { old, new ->
            old as LifecycleCommand.UpdateDns
            new as LifecycleCommand.UpdateDns
            if (old.command.revision > new.command.revision) old.copy(startId = new.startId) else new
        },
        LifecycleKey.TUNNEL_ENDED to { old, new ->
            old as LifecycleCommand.TunnelEnded
            new as LifecycleCommand.TunnelEnded
            if (old.generation > new.generation) old else new
        },
        LifecycleKey.ADDRESS to { old, new ->
            old as LifecycleCommand.NetworkAddressConflict
            new as LifecycleCommand.NetworkAddressConflict
            when {
                old.callbackToken > new.callbackToken -> old
                old.callbackToken < new.callbackToken -> new
                else -> new.copy(
                    networkId = if (old.networkId == new.networkId) new.networkId else null,
                    vpnTunnelIpv4Overlap = old.vpnTunnelIpv4Overlap || new.vpnTunnelIpv4Overlap
                )
            }
        }
    )
)
