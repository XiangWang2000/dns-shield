package io.github.xiangwang2000.dnsshield.service

import java.util.concurrent.TimeUnit
import okhttp3.ConnectionPool
import okhttp3.Dispatcher
import okhttp3.OkHttpClient

/** Owns the shared DoH client generation and endpoint-specific DNS identities. */
internal class DnsDohClients {
    private var baseClient: OkHttpClient? = null
    private val endpointClients = DohEndpointClientCache()

    @Synchronized
    fun base(): OkHttpClient = baseClient ?: createBaseClient().also { baseClient = it }

    /** Replaces the base for tests and retires idle connections from the old generation. */
    @Synchronized
    fun replace(client: OkHttpClient?) {
        val retired = baseClient
        if (retired === client) return
        endpointClients.clear()
        retired?.connectionPool?.evictAll()
        baseClient = client
    }

    /** Retires this network's pool and endpoint clients before a new network generation starts. */
    @Synchronized
    fun reset() = replace(null)

    @Synchronized
    fun clientFor(endpoints: List<DnsDohEndpoint>, endpoint: DnsDohEndpoint): OkHttpClient {
        require(endpoint in endpoints)
        return endpointClients.clientFor(base(), endpoints, endpoint)
    }

    private fun createBaseClient(): OkHttpClient = OkHttpClient.Builder()
        .dns(DohBootstrapDns)
        .dispatcher(
            Dispatcher().apply {
                maxRequestsPerHost = MAX_CONCURRENT_DNS_QUERIES
            }
        )
        .connectTimeout(3, TimeUnit.SECONDS)
        .readTimeout(3, TimeUnit.SECONDS)
        .writeTimeout(3, TimeUnit.SECONDS)
        .callTimeout(DnsRequestDeadline.DEFAULT_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS)
        .connectionPool(ConnectionPool(5, 5, TimeUnit.MINUTES))
        .build()
}
