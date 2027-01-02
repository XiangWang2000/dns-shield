package io.github.xiangwang2000.dnsshield.service

import android.net.VpnService
import android.util.Log
import io.github.xiangwang2000.dnsshield.BuildConfig
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.BypassedApp
import io.github.xiangwang2000.dnsshield.logWarning
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.TAG
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.addLog
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.testHooks
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

internal class VpnTunnelConfiguration(
    val builder: VpnService.Builder,
    val bypassedPackages: Set<String>
)

/** Prepares app exclusions away from the lifecycle dispatcher and stops on superseded starts. */
internal suspend fun VpnService.configureDnsTunnel(
    bypassedList: List<BypassedApp>,
    isCurrent: () -> Boolean
): VpnTunnelConfiguration? = withContext(Dispatchers.IO) {
    currentCoroutineContext().ensureActive()
    if (!isCurrent()) return@withContext null

    if (BuildConfig.VPN_TUNNEL_DEVICE_TEST) {
        addLog(getString(R.string.vpn_test_exclusions))
    } else {
        val count = bypassedList.count(BypassedApp::isBypassed)
        addLog(resources.getQuantityString(R.plurals.vpn_exclusions_loaded, count, count))
    }

    val builder = Builder()
        .setSession("DNS Shield")
        .setBlocking(true)
        // Only the two virtual DNS host routes enter this tunnel.
        .allowFamily(android.system.OsConstants.AF_INET6)
        .setMtu(DnsResponsePacketBuilder.TUN_MTU_BYTES)
        .addAddress(DnsVpnAddresses.IPV4_CLIENT, 32)
        .addRoute(DnsVpnAddresses.IPV4_DNS, 32)
        .addDnsServer(DnsVpnAddresses.IPV4_DNS)
        .addAddress(DnsVpnAddresses.IPV6_CLIENT, 128)
        .addRoute(DnsVpnAddresses.IPV6_DNS, 128)
        .addDnsServer(DnsVpnAddresses.IPV6_DNS)

    val appliedBypassedAppPackageNames = if (testHooks.isolatePackages) {
        builder.addAllowedApplication(packageName)
        runCatching { builder.addAllowedApplication("$packageName.test") }
            .onFailure { logWarning(TAG, "Could not include the instrumentation package in the test VPN") }
        addLog(getString(R.string.vpn_test_scope, packageName))
        emptySet()
    } else {
        applyVpnAppExclusions(
            apps = bypassedList,
            isCurrent = isCurrent,
            disallow = { builder.addDisallowedApplication(it) },
            logSummary = { Log.i(TAG, it) }
        ) ?: return@withContext null
    }
    currentCoroutineContext().ensureActive()
    if (!isCurrent()) return@withContext null
    VpnTunnelConfiguration(builder, appliedBypassedAppPackageNames)
}
