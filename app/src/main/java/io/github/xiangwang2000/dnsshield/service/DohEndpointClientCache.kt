package io.github.xiangwang2000.dnsshield.service

import okhttp3.OkHttpClient

/** Only clients in this generation share the pool and the configuration lock. */
internal class DohEndpointClientCache(val base: OkHttpClient) {
    private var configuration: List<DnsDohEndpoint> = emptyList()
    private var clients: Map<DnsDohEndpoint, OkHttpClient> = emptyMap()

    @Synchronized
    fun clientFor(endpoints: List<DnsDohEndpoint>, endpoint: DnsDohEndpoint): OkHttpClient {
        require(endpoint in endpoints)
        if (configuration != endpoints) {
            // This IO worker must evict before publishing new clients. Deferred eviction
            // on this same pool could close connections opened for the new configuration.
            if (configuration.isNotEmpty()) base.connectionPool.evictAll()
            val nextConfiguration = endpoints.toList()
            val nextClients = nextConfiguration.associateWith { base.forDohEndpoint(it) }
            configuration = nextConfiguration
            clients = nextClients
        }
        return clients.getValue(endpoint)
    }
}
