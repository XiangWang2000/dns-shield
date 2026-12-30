package io.github.xiangwang2000.dnsshield.service

import android.os.Bundle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

/** Exercises production endpoint selection, HTTP/1.1 over local TLS and DNS validation without a VPN. */
@RunWith(AndroidJUnit4::class)
class DohLoopbackInstrumentedBenchmarkTest {
    @Test
    fun coldWarmAndConcurrentQueries() = runBlocking {
        val loopback = "127.0.0.1"
        LocalTlsDohServer(loopback, 0, ::buildLocalDohResponse, keepAlive = true).use { server ->
            val clients = DnsDohClients()
            clients.replace(pinnedUpstreamDnsHttpClient(clients.base()))
            try {
                val endpoint = DnsDohEndpoint(localDohUrl(server.port), LOCAL_DOH_HOST, listOf(loopback), true)
                val endpoints = listOf(endpoint)
                suspend fun lookup(id: Int): Long {
                    val wire = buildDnsQuery("q$id.example.test", id)
                    val query = (DnsMessageValidator.parseQuery(wire) as DnsQueryParseResult.Valid).query
                    val start = System.nanoTime()
                    val result = clients.clientFor(endpoints, endpoint).lookupValidatedDoh(
                        endpoint.url, query, DnsRequestDeadline.fromReceivedAt(start)
                    ) { message -> println(message) }
                    val elapsed = System.nanoTime() - start
                    assertArrayEquals("query $id", buildLocalDohResponse(wire), result?.wire)
                    return elapsed / 1_000L
                }

                val coldMicros = lookup(1)
                val warm = (2..22).map { lookup(it) }.sorted()
                assertEquals("Sequential requests must reuse one TLS connection", 1, server.connectionCount.get())

                val burst = MAX_CONCURRENT_DNS_QUERIES
                val start = System.nanoTime()
                (1..burst).map { async { lookup(100 + it) } }.awaitAll()
                val batchMicros = (System.nanoTime() - start) / 1_000L
                assertEquals(1 + warm.size + burst, server.requestCount.get())
                assertNull(server.failure.get())
                val metrics = "cold_us=$coldMicros warm_n=${warm.size} warm_median_us=${warm[warm.size / 2]} " +
                    "burst_n=$burst batch_us=$batchMicros tls_connections=${server.connectionCount.get()}"
                InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
                    putString("DNS_SHIELD_DOH_LOOPBACK", metrics)
                })
            } finally {
                clients.reset()
            }
        }
    }
}
