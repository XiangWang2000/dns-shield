package io.github.xiangwang2000.dnsshield.service

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import io.github.xiangwang2000.dnsshield.BuildConfig
import io.github.xiangwang2000.dnsshield.logWarning
import kotlinx.coroutines.CompletableDeferred

/** One set of Android callbacks. The service checks the registration token before applying any change. */
internal class VpnNetworkRegistration(
    val token: Long,
    val manager: ConnectivityManager,
    startupValidatedNetworkId: Long?,
    selectedUnderlyingNetworkId: () -> Long?,
    onConflict: (Long?) -> Unit,
    private val onChange: ((UnderlyingNetworkStateReducer) -> UnderlyingNetworkTransition?) -> Unit
) {
    val startupConfirmation = StartupNetworkConfirmation(startupValidatedNetworkId)
    val startupNetworkReady = startupValidatedNetworkId?.let { CompletableDeferred<Unit>() }

    private val conflictCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            // API 24–25 do not guarantee an initial onLinkPropertiesChanged callback.
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
                onConflict(network.networkHandle)
            }
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            val networkId = network.networkHandle
            // A potential IPv4 overlap can be confirmed against the default on the service dispatcher.
            val candidateId = selectedUnderlyingNetworkId() ?: networkId
            if (linkProperties.vpnAddressConflict(networkId, candidateId) != null) {
                onConflict(networkId)
            }
        }
    }

    private val underlyingCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            val context = UnderlyingNetworkIpContext.of(
                linkAddresses = linkProperties.linkAddresses.map { it.toString() },
                routes = linkProperties.routes.map { it.toString() },
                dnsServers = linkProperties.dnsServers.mapNotNull { it.hostAddress },
                nat64Prefix = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    linkProperties.nat64Prefix?.toString()
                } else null,
                privateDnsActive = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                    linkProperties.isPrivateDnsActive,
                privateDnsServerName = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    linkProperties.privateDnsServerName
                } else null
            )
            onChange { reducer ->
                reducer.updateIpContext(network.networkHandle, context).also { transition ->
                    if (BuildConfig.DEBUG) Log.d(DnsVpnService.TAG,
                        "IP context network=${network.networkHandle} selected=${reducer.snapshot().selectedNetworkId} fence=${transition?.shouldFenceDnsState == true}")
                }
            }
        }

        override fun onCapabilitiesChanged(
            network: Network,
            networkCapabilities: NetworkCapabilities
        ) {
            onNetworkEvent(networkFacts(network, networkCapabilities))
        }

        override fun onLost(network: Network) {
            onNetworkEvent(
                UnderlyingNetworkFacts(
                    networkId = network.networkHandle,
                    isVpn = false,
                    hasInternet = false,
                    isValidated = false,
                    hasCaptivePortal = false,
                    lost = true
                )
            )
        }
    }

    private var activeDefaultNetwork: Network? = null
    private val defaultNetworkLock = Any()
    private val defaultCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(defaultNetworkLock) { activeDefaultNetwork = network }
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
                onConflict(null)
            }
        }

        override fun onCapabilitiesChanged(
            network: Network,
            networkCapabilities: NetworkCapabilities
        ) {
            synchronized(defaultNetworkLock) { activeDefaultNetwork = network }
            val facts = networkFacts(network, networkCapabilities)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                if (!facts.isVpn) {
                    onChange { reducer ->
                        reducer.selectDefaultNetwork(network.networkHandle)
                    }
                }
            } else if (facts.isVpn) {
                onChange { reducer ->
                    reducer.selectDefaultNetworkByTransportMask(facts.transportMask)
                }
            } else {
                onChange { reducer ->
                    reducer.selectDefaultNetwork(network.networkHandle)
                }
            }
        }

        override fun onLost(network: Network) {
            val wasActiveDefault = synchronized(defaultNetworkLock) {
                if (activeDefaultNetwork != network) {
                    false
                } else {
                    activeDefaultNetwork = null
                    true
                }
            }
            if (wasActiveDefault && Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
                onChange { reducer ->
                    reducer.selectDefaultNetwork(null)
                }
            }
        }
    }

    private val bestMatchingCallback = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                onChange { it.selectDefaultNetwork(network.networkHandle) }
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities
            ) {
                onChange { it.selectDefaultNetwork(network.networkHandle) }
            }

            override fun onLost(network: Network) {
                onChange { reducer ->
                    reducer.clearSelectedDefaultNetwork(network.networkHandle)
                }
            }
        }
    } else {
        null
    }

    private fun onNetworkEvent(facts: UnderlyingNetworkFacts) {
        onChange { it.update(facts) }
    }

    fun register() {
        // Observe local-only links too. The conflict check excludes VPN transports.
        val conflictRequest = NetworkRequest.Builder()
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        manager.registerNetworkCallback(conflictRequest, conflictCallback)

        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        manager.registerNetworkCallback(request, underlyingCallback)
        manager.registerDefaultNetworkCallback(defaultCallback)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            bestMatchingCallback?.let { callback ->
                manager.registerBestMatchingNetworkCallback(request, callback, Handler(Looper.getMainLooper()))
            }
        }
    }

    fun unregister() {
        listOfNotNull(conflictCallback, underlyingCallback, defaultCallback, bestMatchingCallback).forEach { callback ->
            try {
                manager.unregisterNetworkCallback(callback)
            } catch (exception: Exception) {
                logWarning(DnsVpnService.TAG, "Unable to unregister an underlying network callback", exception)
            }
        }
    }
}

@Suppress("DEPRECATION")
internal fun startupAddressConflict(manager: ConnectivityManager, defaultNetwork: Network?): VpnAddressConflict? {
    return manager.allNetworks.firstNotNullOfOrNull { network ->
        networkAddressConflict(manager, network, selectedIpv4NetworkId = null)
    } ?: defaultNetwork?.let { network ->
        networkAddressConflict(manager, network, network.networkHandle)
            ?.takeIf { manager.activeNetwork == network }
    }
}

internal fun networkAddressConflict(
    manager: ConnectivityManager,
    network: Network,
    selectedIpv4NetworkId: Long?,
    vpnTunnelIpv4Overlap: Boolean = false,
    resolvePhysicalDefaultId: () -> Long? = { null }
): VpnAddressConflict? {
    val capabilities = manager.getNetworkCapabilities(network) ?: return null
    if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
    return manager.getLinkProperties(network)?.vpnAddressConflict(
        network.networkHandle,
        selectedIpv4NetworkId,
        BuildConfig.VPN_TUNNEL_DEVICE_TEST && vpnTunnelIpv4Overlap,
        resolvePhysicalDefaultId
    )
}

internal fun validatedDefaultNetworkBeforeVpn(manager: ConnectivityManager, network: Network?): Long? {
    if (network == null) return null
    val capabilities = manager.getNetworkCapabilities(network) ?: return null
    val facts = networkFacts(network, capabilities)
    return facts.networkId.takeIf {
        !facts.isVpn && facts.hasInternet && facts.isValidated && !facts.hasCaptivePortal &&
            manager.activeNetwork == network
    }
}

private fun networkFacts(
    network: Network,
    capabilities: NetworkCapabilities?
): UnderlyingNetworkFacts {
    val transportMask = capabilities?.let(::physicalTransportMask) ?: 0
    val isVpn = capabilities?.let {
        it.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
            !it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
    } ?: false

    return UnderlyingNetworkFacts(
        networkId = network.networkHandle,
        isVpn = isVpn,
        hasInternet = capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ?: true,
        isValidated = capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
        hasCaptivePortal = capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true,
        transportMask = transportMask
    )
}

private fun physicalTransportMask(capabilities: NetworkCapabilities): Int {
    var mask = 0
    if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) mask = mask or 1
    if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) mask = mask or 2
    if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) mask = mask or 4
    return mask
}
