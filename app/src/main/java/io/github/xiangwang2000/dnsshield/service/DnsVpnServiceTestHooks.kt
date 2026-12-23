package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import androidx.annotation.VisibleForTesting
import io.github.xiangwang2000.dnsshield.BuildConfig
import okhttp3.OkHttpClient
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicLongArray
import java.util.concurrent.atomic.AtomicReference

/**
 * Isolated instrumentation hooks and measurements used by DNS service variants.
 *
 * The process-scoped log and diagnostic data itself remains owned by [DnsLogRuntime].
 */
internal class DnsVpnServiceTestHooks(
    private val plaintextFallbackFence: DnsPlaintextFallbackFence,
    private val closePlaintextFallbackSocketsAsync: (Int, Long) -> Unit,
    private val replaceHttpClient: (OkHttpClient?) -> Unit,
    private val reportIpv4Overlap: (Long) -> Unit
) {
    @Volatile
    private var upstreamDnsStartupBenchmarkIsolation = false

    @Volatile
    private var vpnTunnelBlockingPauseDurationOverrideMillis: Long? = null

    internal val isolatePackages: Boolean
        get() = BuildConfig.VPN_TUNNEL_DEVICE_TEST || upstreamDnsStartupBenchmarkIsolation

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun setUpstreamDnsStartupBenchmarkIsolation(enabled: Boolean) {
        requireUpstreamDnsVariant()
        upstreamDnsStartupBenchmarkIsolation = enabled
    }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun setUpstreamDnsTestPlaintextFallbackPolicy(resolverId: Int, allowed: Boolean) {
        requireUpstreamDnsVariant()
        val revision = ResolverCommandRuntime.revisions.next()
        check(plaintextFallbackFence.requestPolicy(resolverId, revision, allowed))
        check(plaintextFallbackFence.markPersisted(resolverId, revision, allowed))
        check(plaintextFallbackFence.applyStoredPolicy(resolverId, revision, allowed))
        if (!allowed) closePlaintextFallbackSocketsAsync(resolverId, revision)
    }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun runUpstreamDnsTestPlaintextSend(
        resolverId: Int,
        snapshotAllowsPlaintext: Boolean,
        currentPolicyAllowsPlaintext: () -> Boolean,
        send: () -> Unit
    ): Boolean {
        requireUpstreamDnsVariant()
        return plaintextFallbackFence.sendIfAllowed(
            resolverId,
            snapshotAllowsPlaintext,
            currentPolicyAllowsPlaintext,
            send
        )
    }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun recordUpstreamDnsTestBlockedDomain(domain: String, reason: DnsDecisionReason) {
        requireUpstreamDnsVariant()
        DnsLogRuntime.recordDomainDecision(domain, reason)
    }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun setUpstreamDnsTestHttpClient(client: OkHttpClient?) {
        requireUpstreamDnsVariant()
        replaceHttpClient(client)
    }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun diagnosticsSnapshot(): DnsDiagnosticsSnapshot = DnsLogRuntime.diagnosticsSnapshot()

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun resetVpnTunnelDiagnostics() {
        requireVpnTunnelVariant()
        DnsLogRuntime.resetDiagnostics()
        resetVpnTunnelPacketRejectionCounts()
    }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun vpnTunnelPacketRejectionCountsSnapshot(): Map<String, Long> {
        requireVpnTunnelVariant()
        return PacketRejectionReason.values().associate { reason ->
            reason.name to vpnTunnelPacketRejectionCounts.get(reason.ordinal)
        }
    }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun resetVpnTunnelPacketRejectionCounts() {
        requireVpnTunnelVariant()
        for (reason in PacketRejectionReason.values()) {
            vpnTunnelPacketRejectionCounts.set(reason.ordinal, 0L)
        }
    }

    private val vpnTunnelPacketRejectionCounts =
        AtomicLongArray(PacketRejectionReason.values().size)

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal val vpnTunnelPolicyAssemblyNanos: AtomicLong
        get() {
            requireVpnTunnelVariant()
            return policyAssemblyNanos
        }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal val vpnTunnelNetworkChangeCount: AtomicLong
        get() {
            requireVpnTunnelVariant()
            return networkChangeCount
        }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal val vpnTunnelUnderlyingNetworkSnapshot: AtomicReference<UnderlyingNetworkSnapshot?>
        get() {
            requireVpnTunnelVariant()
            return underlyingNetworkSnapshot
        }

    private val policyAssemblyNanos = AtomicLong(-1L)
    private val networkChangeCount = AtomicLong(0L)
    private val underlyingNetworkSnapshot = AtomicReference<UnderlyingNetworkSnapshot?>(null)

    internal fun upstreamOverride(context: Context): Pair<String, Int>? {
        if (!BuildConfig.VPN_TUNNEL_DEVICE_TEST) return null
        val preferences = context.getSharedPreferences(VPN_TUNNEL_TEST_PREFS_NAME, Context.MODE_PRIVATE)
        val host = preferences.getString(VPN_TUNNEL_TEST_UPSTREAM_HOST_KEY, null)
            ?: throw IOException("VPN tunnel test upstream host is missing; refusing non-test DNS.")
        val isLoopbackLiteral = host.matches(Regex("127(?:\\.\\d{1,3}){3}")) ||
            host == "::1" || host == "0:0:0:0:0:0:0:1"
        if (!isLoopbackLiteral) {
            throw IOException("VPN tunnel test upstream must be a loopback IP literal.")
        }
        val address = InetAddress.getByName(host)
        if (!address.isLoopbackAddress) {
            throw IOException("VPN tunnel test upstream is not loopback.")
        }
        val port = preferences.getInt(VPN_TUNNEL_TEST_UPSTREAM_PORT_KEY, -1)
            .takeIf { it in 1..65_535 }
            ?: throw IOException("VPN tunnel test upstream port is missing or invalid.")
        return (address.hostAddress ?: throw IOException("VPN tunnel test upstream host has no IP address.")) to port
    }

    internal fun recordVpnTunnelPolicyAssemblyNanos(elapsedNanos: Long) {
        if (BuildConfig.VPN_TUNNEL_DEVICE_TEST) policyAssemblyNanos.set(elapsedNanos)
    }

    internal fun recordVpnTunnelNetworkSnapshot(
        snapshot: UnderlyingNetworkSnapshot,
        countChange: Boolean = false
    ) {
        if (!BuildConfig.VPN_TUNNEL_DEVICE_TEST) return
        underlyingNetworkSnapshot.set(snapshot)
        if (countChange) networkChangeCount.incrementAndGet()
    }

    internal fun recordVpnTunnelPacketRejection(reason: PacketRejectionReason) {
        if (BuildConfig.VPN_TUNNEL_DEVICE_TEST) vpnTunnelPacketRejectionCounts.incrementAndGet(reason.ordinal)
    }

    // The hook belongs to the process, so recreating the service cannot reset the count.
    private val vpnTunnelChanges = AtomicLong()

    internal fun recordVpnTunnelChange() {
        if (BuildConfig.VPN_TUNNEL_DEVICE_TEST) vpnTunnelChanges.incrementAndGet()
    }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun vpnTunnelChangeCount(): Long {
        requireVpnTunnelVariant()
        return vpnTunnelChanges.get()
    }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun reportVpnTunnelIpv4Overlap(networkId: Long) {
        requireVpnTunnelVariant()
        reportIpv4Overlap(networkId)
    }

    internal fun blockingPauseDurationMillis(defaultDurationMillis: Long): Long =
        if (BuildConfig.VPN_TUNNEL_DEVICE_TEST) {
            vpnTunnelBlockingPauseDurationOverrideMillis ?: defaultDurationMillis
        } else {
            defaultDurationMillis
        }

    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun setVpnTunnelTestBlockingPauseDurationMillis(durationMillis: Long?) {
        requireVpnTunnelVariant()
        require(durationMillis == null || durationMillis in 1L..60_000L) {
            "VPN tunnel test pause duration must be null or between 1 and 60,000 ms."
        }
        vpnTunnelBlockingPauseDurationOverrideMillis = durationMillis
    }

    private fun requireUpstreamDnsVariant() {
        check(BuildConfig.APPLICATION_ID.endsWith(".upstreamdnstest")) {
            "This test hook is available only in the Upstream DNS test variant."
        }
    }

    private fun requireVpnTunnelVariant() {
        check(BuildConfig.VPN_TUNNEL_DEVICE_TEST) {
            "This test hook is available only in the VPN tunnel device-test variant."
        }
    }

    companion object {
        @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
        internal const val VPN_TUNNEL_TEST_PREFS_NAME = "vpn_tunnel_test"

        @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
        internal const val VPN_TUNNEL_TEST_UPSTREAM_HOST_KEY = "upstream_host"

        @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
        internal const val VPN_TUNNEL_TEST_UPSTREAM_PORT_KEY = "upstream_port"
    }
}
