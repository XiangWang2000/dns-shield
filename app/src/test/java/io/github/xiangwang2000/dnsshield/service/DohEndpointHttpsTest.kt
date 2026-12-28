package io.github.xiangwang2000.dnsshield.service

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.async
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotSame
import kotlin.test.assertSame
import okhttp3.EventListener
import okhttp3.Call
import okhttp3.Connection
import okhttp3.Handshake
import okhttp3.OkHttpClient

class DohEndpointHttpsTest {
    @Test
    fun sharedDohClientDoesNotUseSystemProxy() {
        val clients = DnsDohClients()
        try {
            assertSame(Proxy.NO_PROXY, clients.base().proxy)
        } finally {
            clients.reset()
        }
    }

    @Test
    fun acceptsMaximumLengthDnsResponseOverLocalHttps() = runBlocking {
        val queryBytes = DnsTestMessages.query(type = 16)
        val expected = DnsTestMessages.responseWithLargeTextAnswer(queryBytes)
        LocalHttpsDns("127.0.0.1", responseFor = { request ->
            assertContentEquals(queryBytes, request)
            expected
        }).use { server ->
            val ep = endpoint("dns.example.test", server.port, "large-response", "127.0.0.1")
            val base = trustedClient()
            try {
                val query = (DnsMessageValidator.parseQuery(queryBytes) as DnsQueryParseResult.Valid).query
                val response = base.forDohEndpoint(ep).lookupValidatedDoh(
                    ep.url, query,
                    DnsRequestDeadline.fromReceivedAt(System.nanoTime(), timeoutMillis = 3_000)
                ) { _ -> }?.wire
                assertContentEquals(expected, response)
                assertEquals(DnsMessageValidator.MAX_DNS_RESPONSE_BYTES, response?.size)
            } finally { closeClient(base) }
        }
    }

    @Test
    fun slowPrimaryTlsBodyAllowsSameUrlWithAlternateBootstrapBeforeDeadline() = runBlocking {
        val releasePrimaryBody = java.util.concurrent.CountDownLatch(1)
        LocalHttpsDns("127.0.0.1", slowBodyGate = releasePrimaryBody).use { primary ->
            LocalHttpsDns("127.0.0.2", primary.port).use { secondary ->
                val primaryEndpoint = endpoint("dns.example.test", primary.port, "dns-query", "127.0.0.1")
                val secondaryEndpoint = primaryEndpoint.copy(bootstrapAddresses = listOf("127.0.0.2"))
                val queryBytes = DnsTestMessages.query(name = "slow-body.example")
                val query = (DnsMessageValidator.parseQuery(queryBytes) as DnsQueryParseResult.Valid).query
                val requestStartedAtNanos = System.nanoTime()
                val deadline = DnsRequestDeadline.fromReceivedAt(requestStartedAtNanos, timeoutMillis = 6_000)
                val base = trustedClient()
                val udpAttempts = AtomicInteger()
                val resolution = async {
                    DnsTransportPolicy.resolve(
                        allowPlaintextFallback = false,
                        endpoints = listOf(primaryEndpoint, secondaryEndpoint),
                        deadline = deadline,
                        dohQuery = { endpoint, attemptTimeoutMillis ->
                            base.forDohEndpoint(endpoint).lookupValidatedDoh(
                                endpointUrl = endpoint.url,
                                query = query,
                                deadline = deadline,
                                attemptTimeoutMillis = attemptTimeoutMillis
                            ) { _ -> }
                        },
                        plaintextQuery = {
                            udpAttempts.incrementAndGet()
                            null
                        }
                    )
                }

                try {
                    val slowBodyStarted = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        primary.bodyStarted.await(4, java.util.concurrent.TimeUnit.SECONDS)
                    }
                    kotlin.test.assertTrue(slowBodyStarted, "Primary should enter its TLS response body")

                    val outcome = resolution.await()
                    assertEquals(DnsTransport.ENCRYPTED_HTTPS, outcome.transport)
                    assertContentEquals(DnsTestMessages.response(queryBytes), outcome.response)
                    assertEquals(primaryEndpoint.url, secondaryEndpoint.url)
                    assertEquals(listOf("/dns-query"), primary.paths.toList())
                    assertEquals(listOf("/dns-query"), secondary.paths.toList())
                    assertEquals(0, udpAttempts.get())
                    val elapsedMillis = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
                        System.nanoTime() - requestStartedAtNanos
                    )
                    kotlin.test.assertTrue(elapsedMillis in 2_000L until 6_000L, "Resolution exceeded its original deadline")
                } finally {
                    releasePrimaryBody.countDown()
                    resolution.cancel()
                    resolution.join()
                    closeClient(base)
                }
            }
        }
    }

    @Test
    fun sameHostnameEndpointsUseTheirOwnBootstrapAddress() = runBlocking {
        LocalHttpsDns("127.0.0.1").use { primary ->
            LocalHttpsDns("127.0.0.2", primary.port).use { secondary ->
                val a = endpoint("dns.example.test", primary.port, "primary", "127.0.0.1")
                val b = endpoint("dns.example.test", secondary.port, "secondary", "127.0.0.2")
                val base = trustedClient()
                try {
                    lookup(base.forDohEndpoint(a), a, "primary.example")
                    assertEquals(listOf("/primary"), primary.paths.toList())
                    assertEquals(emptyList(), secondary.paths.toList())
                    lookup(base.forDohEndpoint(b), b, "secondary.example")
                    assertEquals(listOf("/secondary"), secondary.paths.toList())
                } finally { closeClient(base) }
            }
        }
    }

    @Test
    fun repeatedUniqueQueriesMeasureConnectionAndTlsCounts() = runBlocking {
        LocalHttpsDns("127.0.0.1").use { server ->
            val connects = AtomicInteger()
            val handshakes = AtomicInteger()
            val base = trustedClient().newBuilder().eventListener(object : EventListener() {
                override fun connectionAcquired(call: Call, connection: Connection) { connects.incrementAndGet() }
                override fun secureConnectEnd(call: Call, handshake: Handshake?) { handshakes.incrementAndGet() }
            }).build()
            val ep = endpoint("dns.example.test", server.port, "dns-query", "127.0.0.1")
            try {
                repeat(5) { lookup(base.forDohEndpoint(ep), ep, "unique-$it.example") }
                assertEquals(5, server.paths.size)
                assertEquals(5, connects.get())
                println("DOH_POOL_BASELINE unique_queries=5 acquired=${connects.get()} tls=${handshakes.get()}")
                assertEquals(5, handshakes.get(), "Baseline must reproduce per-query TLS before caching clients")
            } finally { closeClient(base) }
        }
    }

    @Test
    fun emptySecondaryCannotOverridePrimaryAndOtherHostsAndPortsRemainBound() = runBlocking {
        LocalHttpsDns("127.0.0.1").use { first ->
            LocalHttpsDns("127.0.0.2").use { second ->
                val primary = endpoint("dns.example.test", first.port, "primary", "127.0.0.1")
                val empty = primary.copy(url = "https://dns.example.test:${second.port}/empty", bootstrapAddresses = emptyList())
                val other = endpoint("other.example.test", second.port, "other", "127.0.0.2")
                val sameHostOtherPort = endpoint("dns.example.test", second.port, "other-port", "127.0.0.2")
                val builtIn = endpoint("dns.google", first.port, "built-in", "127.0.0.1").copy(isCustom = false)
                val base = trustedClient()
                try {
                    kotlin.test.assertFailsWith<java.net.UnknownHostException> {
                        DohBootstrapDns.forEndpoint(empty).lookup(empty.hostname)
                    }
                    lookup(base.forDohEndpoint(primary), primary, "primary-with-empty-secondary.example")
                    lookup(base.forDohEndpoint(other), other, "other.example")
                    lookup(base.forDohEndpoint(sameHostOtherPort), sameHostOtherPort, "other-port.example")
                    lookup(base.forDohEndpoint(builtIn), builtIn, "built-in.example")
                    assertEquals(listOf("/primary", "/built-in"), first.paths.toList())
                    assertEquals(listOf("/other", "/other-port"), second.paths.toList())
                } finally { closeClient(base) }
            }
        }
    }

    @Test
    fun hostnameVerificationRejectsCertificateForAnotherHost() = runBlocking {
        LocalHttpsDns("127.0.0.1").use { server ->
            val endpoint = endpoint("wrong.example.test", server.port, "dns-query", "127.0.0.1")
            val base = trustedClient()
            try {
                val bytes = DnsTestMessages.query()
                val query = (DnsMessageValidator.parseQuery(bytes) as DnsQueryParseResult.Valid).query
                kotlin.test.assertNull(base.forDohEndpoint(endpoint).lookupValidatedDoh(endpoint.url, query,
                    DnsRequestDeadline.fromReceivedAt(System.nanoTime(), timeoutMillis = 3000)) { _ -> })
                assertEquals(emptyList(), server.paths.toList())
            } finally { closeClient(base) }
        }
    }

    @Test
    fun cachedEndpointClientReusesConnectionAcrossUniqueQueriesAndRetiresOnChange() = runBlocking {
        LocalHttpsDns("127.0.0.1").use { first ->
            LocalHttpsDns("127.0.0.2", first.port).use { second ->
                val handshakes = AtomicInteger()
                val handshakeListener = object : EventListener() {
                    override fun secureConnectEnd(call: Call, handshake: Handshake?) { handshakes.incrementAndGet() }
                }
                val base = trustedClient().newBuilder().eventListener(handshakeListener).build()
                val nextNetworkBase = trustedClient().newBuilder().eventListener(handshakeListener).build()
                val primary = endpoint("dns.example.test", first.port, "primary", "127.0.0.1")
                val backup = endpoint("dns.example.test", second.port, "backup", "127.0.0.2")
                val configuration = listOf(primary, backup)
                val cache = DnsDohClients().apply { replace(base) }
                try {
                    val primaryClient = cache.clientFor(configuration, primary)
                    val backupClient = cache.clientFor(configuration, backup)
                    assertSame(base.connectionPool, primaryClient.connectionPool)
                    assertSame(primaryClient.connectionPool, backupClient.connectionPool)
                    assertSame(base.dispatcher, primaryClient.dispatcher)
                    assertSame(primaryClient.dispatcher, backupClient.dispatcher)
                    repeat(5) { lookup(primaryClient, primary, "cached-$it.example") }
                    assertEquals(5, first.paths.size)
                    assertEquals(1, handshakes.get(), "Unique DNS queries should reuse one HTTPS connection")
                    println("DOH_POOL_CANDIDATE unique_queries=5 tls=${handshakes.get()}")
                    lookup(backupClient, backup, "backup.example")
                    assertEquals(listOf("/backup"), second.paths.toList())
                    assertEquals(2, handshakes.get())
                    val edited = primary.copy(bootstrapAddresses = listOf("127.0.0.2"))
                    val editedClient = cache.clientFor(listOf(edited, backup), edited)
                    assertEquals(0, base.connectionPool.idleConnectionCount(), "Configuration changes must retire idle sockets")
                    lookup(editedClient, edited, "edited-bootstrap.example")
                    assertEquals(listOf("/backup", "/primary"), second.paths.toList())
                    assertEquals(3, handshakes.get(), "Bootstrap edits must retire DNS identity")
                    cache.replace(nextNetworkBase)
                    assertEquals(0, base.connectionPool.idleConnectionCount())
                    lookup(cache.clientFor(listOf(edited, backup), edited), edited, "new-network.example")
                    assertEquals(4, handshakes.get(), "New network/TLS base must retire endpoint clients")
                } finally {
                    closeClient(base)
                    closeClient(nextNetworkBase)
                }
            }
        }
    }

    @Test
    fun sessionDetachDoesNotWaitForAnEndpointTlsClose() = runBlocking {
        val closing = CountDownLatch(1)
        val release = CountDownLatch(1)
        val sockets = object : SocketFactory() {
            override fun createSocket() = object : Socket() {
                override fun close() {
                    closing.countDown()
                    try {
                        check(release.await(10, TimeUnit.SECONDS))
                    } finally {
                        super.close()
                    }
                }
            }
            override fun createSocket(host: String, port: Int) = Socket(host, port)
            override fun createSocket(host: InetAddress, port: Int) = Socket(host, port)
            override fun createSocket(host: String, port: Int, local: InetAddress, localPort: Int) =
                Socket(host, port, local, localPort)
            override fun createSocket(host: InetAddress, port: Int, local: InetAddress, localPort: Int) =
                Socket(host, port, local, localPort)
        }
        LocalHttpsDns("127.0.0.1").use { server ->
            val base = trustedClient().newBuilder().socketFactory(sockets).build()
            val clients = DnsDohClients()
            clients.replace(base)
            try {
                val ep = endpoint("dns.example.test", server.port, "dns-query", "127.0.0.1")
                lookup(clients.clientFor(listOf(ep), ep), ep, "before-edit.example")
                assertEquals(1, base.connectionPool.idleConnectionCount())
                val edited = ep.copy(bootstrapAddresses = listOf("127.0.0.2"))
                val editing = async(Dispatchers.IO) { clients.clientFor(listOf(edited), edited) }
                check(closing.await(3, TimeUnit.SECONDS)) { "Endpoint change did not close the old socket" }
                val detached = CompletableDeferred<okhttp3.ConnectionPool>()
                val stopping = async(Dispatchers.IO) { clients.reset { detached.complete(it) } }
                assertSame(base.connectionPool, withTimeout(2_000) { detached.await() })
                val fresh = clients.clientFor(listOf(ep), ep)
                assertNotSame(base.connectionPool, fresh.connectionPool)
                release.countDown()
                stopping.await()
                assertFailsWith<CancellationException> { editing.await() }
                assertSame(fresh, clients.clientFor(listOf(ep), ep))
            } finally {
                release.countDown()
                clients.reset()
                closeClient(base)
            }
        }
    }

    @Test
    fun serviceInstancesHaveSeparateDohClientsAndPools() {
        val first = DnsDohClients()
        val second = DnsDohClients()
        val client = first.base()
        val other = second.base()
        try {
            assertSame(client, first.base())
            assertNotSame(client.connectionPool, other.connectionPool)
            first.reset()
            assertSame(other, second.base())
            assertNotSame(client, first.base())
        } finally {
            first.reset()
            second.reset()
        }
    }

    @Test
    fun resetRetiresIdleConnectionsBeforeTheNextNetworkGeneration() = runBlocking {
        LocalHttpsDns("127.0.0.1").use { server ->
            val ep = endpoint("dns.example.test", server.port, "dns-query", "127.0.0.1")
            val firstBase = trustedClient()
            val nextBase = trustedClient()
            val clients = DnsDohClients()
            try {
                clients.replace(firstBase)
                val firstClient = clients.clientFor(listOf(ep), ep)
                lookup(firstClient, ep, "before-network-change.example")
                assertEquals(1, firstBase.connectionPool.idleConnectionCount())

                clients.reset()
                assertEquals(0, firstBase.connectionPool.connectionCount(), "Network reset must close the idle pool")

                clients.replace(nextBase)
                val nextClient = clients.clientFor(listOf(ep), ep)
                assertNotSame(firstClient, nextClient)
                assertNotSame(firstBase.connectionPool, nextBase.connectionPool)
                lookup(nextClient, ep, "after-network-change.example")
                assertEquals(2, server.paths.size)
            } finally {
                clients.reset()
                closeClient(firstBase)
                closeClient(nextBase)
            }
        }
    }

    @Test
    fun stoppingAndDestroyingSessionLeaveTlsCleanupToWorkerEvenAcrossRestart() = runBlocking {
        LocalHttpsDns("127.0.0.1").use { server ->
            val ep = endpoint("dns.example.test", server.port, "dns-query", "127.0.0.1")
            val first = trustedClient()
            val next = trustedClient()
            val clients = DnsDohClients()
            try {
                clients.replace(first)
                lookup(clients.clientFor(listOf(ep), ep), ep, "before-stop.example")
                assertEquals(1, first.connectionPool.idleConnectionCount())

                val retired = mutableListOf<okhttp3.ConnectionPool>()
                clients.reset { retired.add(it) }
                clients.reset { retired.add(it) }
                assertSame(first.connectionPool, retired.single())
                assertEquals(1, first.connectionPool.idleConnectionCount(), "No TLS close on the stopping thread")

                clients.replace(next)
                val restarted = clients.clientFor(listOf(ep), ep)
                assertSame(next.connectionPool, restarted.connectionPool)
                lookup(restarted, ep, "after-restart.example")
                assertEquals(1, first.connectionPool.idleConnectionCount(), "No implicit eviction on client lookup")
                retired.single().evictAll()
                assertEquals(0, first.connectionPool.connectionCount())
                assertEquals(1, next.connectionPool.idleConnectionCount())
                assertSame(restarted, clients.clientFor(listOf(ep), ep))
            } finally {
                clients.reset()
                closeClient(first)
                closeClient(next)
            }
        }
    }

    @Test
    fun cancellationEndsOnlyTheCallAndCachedClientCanServeNextQuery() = runBlocking {
        val entered = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val calls = AtomicInteger()
        LocalHttpsDns("127.0.0.1", beforeReply = {
            if (calls.incrementAndGet() == 1) {
                entered.countDown()
                check(release.await(3, java.util.concurrent.TimeUnit.SECONDS))
            }
        }).use { server ->
            val ep = endpoint("dns.example.test", server.port, "dns-query", "127.0.0.1")
            val base = trustedClient()
            val cache = DohEndpointClientCache(base)
            try {
                val job = async {
                    lookup(cache.clientFor(listOf(ep), ep), ep, "cancelled.example")
                }
                kotlin.test.assertTrue(kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    entered.await(3, java.util.concurrent.TimeUnit.SECONDS)
                })
                job.cancel()
                job.join()
                kotlin.test.assertTrue(job.isCancelled)
                release.countDown()
                lookup(cache.clientFor(listOf(ep), ep), ep, "after-cancel.example")
                assertEquals(2, calls.get())
            } finally {
                release.countDown()
                closeClient(base)
            }
        }
    }

    private fun endpoint(host: String, port: Int, path: String, ip: String) =
        DnsDohEndpoint("https://$host:$port/$path", host, listOf(ip), true)

    private suspend fun lookup(client: OkHttpClient, endpoint: DnsDohEndpoint, domain: String) {
        val bytes = DnsTestMessages.query(name = domain)
        val query = (DnsMessageValidator.parseQuery(bytes) as DnsQueryParseResult.Valid).query
        val response = client.lookupValidatedDoh(endpoint.url, query,
            DnsRequestDeadline.fromReceivedAt(System.nanoTime(), timeoutMillis = 3000)) { _ -> }?.wire
        assertContentEquals(DnsTestMessages.response(bytes), response)
    }

    private class LocalHttpsDns(
        ip: String,
        requestedPort: Int = 0,
        private val beforeReply: () -> Unit = {},
        private val responseFor: (ByteArray) -> ByteArray = { DnsTestMessages.response(it) },
        private val slowBodyGate: java.util.concurrent.CountDownLatch? = null
    ) : AutoCloseable {
        val paths = java.util.concurrent.CopyOnWriteArrayList<String>()
        val bodyStarted = java.util.concurrent.CountDownLatch(1)
        private val server = HttpsServer.create(InetSocketAddress(ip, requestedPort), 0).apply {
            httpsConfigurator = HttpsConfigurator(sslContext())
            createContext("/") { exchange ->
                exchange.use {
                    paths += it.requestURI.path
                    val request = it.requestBody.readBytes()
                    beforeReply()
                    val response = responseFor(request)
                    it.responseHeaders.set("Content-Type", "application/dns-message")
                    it.sendResponseHeaders(200, response.size.toLong())
                    if (slowBodyGate == null) {
                        it.responseBody.write(response)
                    } else {
                        it.responseBody.write(response, 0, 1)
                        it.responseBody.flush()
                        bodyStarted.countDown()
                        slowBodyGate.await(10, java.util.concurrent.TimeUnit.SECONDS)
                    }
                }
            }
            start()
        }
        val port get() = server.address.port
        override fun close() = server.stop(0)
    }

    companion object {
        private fun keyStore(): KeyStore = KeyStore.getInstance("PKCS12").apply {
            DohEndpointHttpsTest::class.java.getResourceAsStream("/doh-local-test.p12").use {
                load(requireNotNull(it), "test-only-password".toCharArray())
            }
        }
        private fun sslContext(): SSLContext {
            val km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(keyStore(), "test-only-password".toCharArray())
            }
            return SSLContext.getInstance("TLS").apply { init(km.keyManagers, null, null) }
        }
        private fun trustedClient(): OkHttpClient {
            val tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(keyStore()) }
            val trust = tm.trustManagers.single() as X509TrustManager
            val context = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), null) }
            return OkHttpClient.Builder().sslSocketFactory(context.socketFactory, trust).build()
        }
        private fun closeClient(client: OkHttpClient) {
            client.connectionPool.evictAll()
            client.dispatcher.executorService.shutdownNow()
        }
    }
}
