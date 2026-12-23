package io.github.xiangwang2000.dnsshield.service

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build

internal enum class VpnAddressConflict { IPV4, IPV6 }

internal inline fun classifyVpnAddressConflict(
    networkId: Long,
    selectedIpv4NetworkId: Long?,
    overlapsIpv6: () -> Boolean,
    overlapsIpv4: () -> Boolean,
    resolvePhysicalDefaultId: () -> Long? = { null }
): VpnAddressConflict? = when {
    overlapsIpv6() -> VpnAddressConflict.IPV6
    selectedIpv4NetworkId != null && networkId != selectedIpv4NetworkId -> null
    overlapsIpv4() && networkId == (selectedIpv4NetworkId ?: resolvePhysicalDefaultId()) -> VpnAddressConflict.IPV4
    else -> null
}

internal fun LinkProperties.vpnAddressConflict(
    networkId: Long,
    selectedIpv4NetworkId: Long?,
    vpnTunnelIpv4Overlap: Boolean = false,
    resolvePhysicalDefaultId: () -> Long? = { null }
): VpnAddressConflict? = classifyVpnAddressConflict(
    networkId,
    selectedIpv4NetworkId,
    overlapsIpv6 = { overlapsVirtualIpv6() },
    overlapsIpv4 = { vpnTunnelIpv4Overlap || overlapsVirtualIpv4() },
    resolvePhysicalDefaultId = resolvePhysicalDefaultId
)

@Suppress("DEPRECATION")
internal fun ConnectivityManager.physicalDefaultForAddressCheck(): Network? {
    val appDefault = activeNetwork ?: return null
    val defaultCapabilities = getNetworkCapabilities(appDefault) ?: return null
    if (!defaultCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return appDefault
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) return null

    // Older Android can report our VPN as the app default without an underlying transport.
    // Match the platform's legacy physical default only when it identifies one network.
    fun connectedDefaultType(): Int? = activeNetworkInfo?.takeIf { it.isConnected }?.type
    val defaultType = connectedDefaultType() ?: return null
    val physicalDefault = allNetworks.asSequence()
        .filter { candidate ->
            val capabilities = getNetworkCapabilities(candidate) ?: return@filter false
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED) &&
                getNetworkInfo(candidate)?.let { it.isConnected && it.type == defaultType } == true
        }
        .singleOrNull()

    return physicalDefault?.takeIf {
        activeNetwork == appDefault && connectedDefaultType() == defaultType
    }
}

private fun LinkProperties.overlapsVirtualIpv4(): Boolean {
    if (linkAddresses.any { link ->
            val address = link.address.address
            address.size == 4 && DnsVpnAddresses.conflictsWithIpv4PrefixOrGateway(address, link.prefixLength)
        }) return true
    return routes.any { route ->
        val prefix = route.destination
        val address = prefix.address.address
        address.size == 4 && DnsVpnAddresses.conflictsWithIpv4PrefixOrGateway(
            address,
            prefix.prefixLength,
            route.gateway?.address
        )
    }
}

private fun LinkProperties.overlapsVirtualIpv6(): Boolean {
    if (linkAddresses.any { link ->
            val address = link.address.address
            address.size == 16 && DnsVpnAddresses.overlapsIpv6Prefix(address, link.prefixLength)
        }) return true
    // Only explicit route prefixes can overlap a virtual address.
    return routes.any { route ->
        val prefix = route.destination
        val address = prefix.address.address
        prefix.prefixLength > 0 && address.size == 16 &&
            DnsVpnAddresses.overlapsIpv6Prefix(address, prefix.prefixLength)
    }
}
