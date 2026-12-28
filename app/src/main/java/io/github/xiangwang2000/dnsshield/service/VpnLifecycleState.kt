package io.github.xiangwang2000.dnsshield.service

import java.util.concurrent.atomic.AtomicLong

enum class VpnLifecycleState {
    STOPPED,
    STARTING,
    RUNNING,
    STOPPING,
    FAILED;

    internal val isRunning: Boolean
        get() = this == RUNNING

    internal val canStart: Boolean
        get() = this == STOPPED || this == FAILED

    internal fun toggleAction(): VpnToggleAction = when (this) {
        STOPPED, FAILED -> VpnToggleAction.START
        STARTING, RUNNING -> VpnToggleAction.STOP
        STOPPING -> VpnToggleAction.NONE
    }

    // Android may destroy the service after stopVpn has already published STOPPED.
    internal val shouldSignalStoppingOnDestroy: Boolean
        get() = this == STARTING || this == RUNNING

    internal fun stateAfterServiceDestroy(): VpnLifecycleState =
        if (this == FAILED) FAILED else STOPPED
}

internal enum class VpnToggleAction {
    START,
    STOP,
    NONE
}

internal class VpnLifecycleRequestTracker {
    private val generation = AtomicLong()

    fun nextRequest(): Long = generation.incrementAndGet()

    fun isCurrent(requestGeneration: Long): Boolean =
        generation.get() == requestGeneration
}

internal class VpnLifecycleCommandTracker {
    private var pendingCommands = 0
    private var deferredIdleStopStartId: Int? = null

    @Synchronized
    fun commandEnqueued() {
        pendingCommands++
    }

    @Synchronized
    fun commandCompleted(): Int? {
        check(pendingCommands > 0) { "No VPN lifecycle command is pending" }
        pendingCommands--
        if (pendingCommands > 0) return null

        return deferredIdleStopStartId.also { deferredIdleStopStartId = null }
    }

    @Synchronized
    fun requestIdleStop(startId: Int, state: VpnLifecycleState): Int? {
        if (pendingCommands == 0) {
            return startId.takeIf { state == VpnLifecycleState.STOPPED || state == VpnLifecycleState.FAILED }
        }
        deferredIdleStopStartId = maxOf(deferredIdleStopStartId ?: startId, startId)
        return null
    }

    @Synchronized
    fun pendingCommandCount(): Int = pendingCommands
}

internal fun isCurrentTunnelEnded(
    endedGeneration: Long,
    currentGeneration: Long,
    endedDescriptor: Any,
    currentDescriptor: Any?,
    lifecycleState: VpnLifecycleState
): Boolean =
    endedGeneration == currentGeneration &&
        endedDescriptor === currentDescriptor &&
        lifecycleState == VpnLifecycleState.RUNNING
