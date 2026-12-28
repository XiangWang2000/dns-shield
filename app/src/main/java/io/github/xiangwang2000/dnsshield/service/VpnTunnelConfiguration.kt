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

internal class VpnTunnelConfiguration(
    val builder: VpnService.Builder,
    val bypassedPackages: Set<String>
)

/** Called on the service dispatcher so establish and descriptor ownership remain serialized. */
internal fun VpnService.configureDnsTunnel(bypassedList: List<BypassedApp>): VpnTunnelConfiguration {
    if (BuildConfig.VPN_TUNNEL_DEVICE_TEST) {
        addLog(getString(R.string.vpn_test_exclusions))
    } else {
        addLog(resources.getQuantityString(R.plurals.vpn_exclusions_loaded, bypassedList.size, bypassedList.size))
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
            disallow = { builder.addDisallowedApplication(it) },
            onApplied = { addLog(getString(R.string.vpn_app_excluded, it.appName, it.packageName)) },
            logSummary = { Log.i(TAG, it) }
        )
    }
    return VpnTunnelConfiguration(builder, appliedBypassedAppPackageNames)
}
