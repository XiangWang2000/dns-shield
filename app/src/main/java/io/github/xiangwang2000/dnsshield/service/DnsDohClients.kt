package io.github.xiangwang2000.dnsshield.service

import java.net.Proxy
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import okhttp3.ConnectionPool
import okhttp3.Dispatcher
import okhttp3.OkHttpClient

/** Owns the shared DoH client generation and endpoint-specific DNS identities. */
internal class DnsDohClients {
    @Volatile private var generation: DohEndpointClientCache? = null

    @Synchronized
    private fun current(): DohEndpointClientCache =
        generation ?: DohEndpointClientCache(createBaseClient()).also { generation = it }

    fun base(): OkHttpClient = current().base

    /** Replace the base for tests, closing the retired pool synchronously. */
    fun replace(client: OkHttpClient?) {
        swapBase(client)?.evictAll()
    }

    /** Detach synchronously. Session teardown can then close only the retired pool off main. */
    fun reset(evict: (ConnectionPool) -> Unit = ConnectionPool::evictAll) {
        swapBase(null)?.let(evict)
    }

    @Synchronized
    private fun swapBase(client: OkHttpClient?): ConnectionPool? {
        val retired = generation?.base
        if (retired === client) return null
        generation = client?.let(::DohEndpointClientCache)
        return retired?.connectionPool
    }

    // Never hold the session lock during configuration changes. TLS close can block on IO.
    fun clientFor(endpoints: List<DnsDohEndpoint>, endpoint: DnsDohEndpoint): OkHttpClient {
        val selected = current()
        val client = selected.clientFor(endpoints, endpoint)
        // A reset may have retired this pool while the worker was closing an idle socket.
        if (generation !== selected) throw CancellationException("DoH generation retired")
        return client
    }

    private fun createBaseClient(): OkHttpClient = OkHttpClient.Builder()
        .proxy(Proxy.NO_PROXY)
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
