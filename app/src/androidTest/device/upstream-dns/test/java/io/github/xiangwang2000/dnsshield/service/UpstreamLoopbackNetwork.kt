package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout

internal suspend fun awaitUpstreamLoopbackNetwork(context: Context, timeoutMillis: Long) {
    val connectivity = context.getSystemService(ConnectivityManager::class.java)
    withTimeout(timeoutMillis) {
        while (connectivity.activeNetwork?.let(connectivity::getNetworkCapabilities)
                ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true
        ) {
            delay(100)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            DnsVpnService.underlyingNetworkConnectivityFlow.first { it == UnderlyingNetworkConnectivity.ONLINE }
        } else {
            // Nougat can report only the VPN transport, leaving the physical underlay UNKNOWN.
            // The upstream is loopback. Let the initial route callbacks settle before sending.
            delay(1_000)
        }
    }
}
