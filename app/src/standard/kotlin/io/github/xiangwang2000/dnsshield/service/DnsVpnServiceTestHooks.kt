package io.github.xiangwang2000.dnsshield.service

import android.content.Context

/** No test state or mutators in ordinary builds. R8 can remove these constant calls. */
@Suppress("UNUSED_PARAMETER")
internal object DnsVpnServiceTestHooks {
    const val isolatePackages = false
    fun upstreamOverride(context: Context): Pair<String, Int>? = null
    fun blockingPauseDurationMillis(defaultDurationMillis: Long) = defaultDurationMillis
    fun recordVpnTunnelPolicyAssemblyNanos(elapsedNanos: Long) = Unit
    fun recordVpnTunnelNetworkSnapshot(snapshot: UnderlyingNetworkSnapshot, countChange: Boolean = false) = Unit
    fun recordVpnTunnelPacketRejection(reason: PacketRejectionReason) = Unit
    fun recordVpnTunnelChange() = Unit
}
