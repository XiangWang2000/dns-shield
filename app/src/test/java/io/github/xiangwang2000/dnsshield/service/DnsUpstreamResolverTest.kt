package io.github.xiangwang2000.dnsshield.service

import io.github.xiangwang2000.dnsshield.blocking.CompiledBlocklistStatus
import io.github.xiangwang2000.dnsshield.blocking.DomainMatcher
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyAssembly
import io.github.xiangwang2000.dnsshield.data.DnsResolverMode
import io.github.xiangwang2000.dnsshield.data.DnsServer
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertNotSame
import kotlin.test.assertSame
import kotlin.test.assertTrue
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody

class DnsUpstreamResolverTest {
    @Test
    fun optionalUdpSig0ResponseRetriesOriginalQueryOnFreshSocketAndPreservesSignedReply() {
        val originalQuery = DnsTestMessages.query(
            name = QUERY_NAME,
            edns = true,
            udpPayloadSize = ADVERTISED_UDP_BYTES
        )
        assertFalse(assertIsValidUdpQuery(originalQuery).hasSig0)
        assertEquals(
            ADVERTISED_UDP_BYTES,
            readUnsignedShort(originalQuery, DnsTestMessages.queryQuestionEnd(originalQuery) + 3)
        )
        val run = runUdpScenario(originalQuery, signRetry = true)

        assertEquals(2, run.requests.size)
        assertFalse(run.requests[0].contentEquals(originalQuery))
        assertEquals(
            DnsMessageValidator.MAX_UDP_RESPONSE_BYTES,
            readUnsignedShort(run.requests[0], DnsTestMessages.queryQuestionEnd(run.requests[0]) + 3)
        )
        assertContentEquals(originalQuery, run.requests[1])
        assertEquals(DnsTransport.PLAINTEXT_UDP, run.outcome.transport)
        val returned = assertNotNull(run.outcome.response)
        assertContentEquals(run.responses[1], returned)
        assertSig0TransactionValid(run.responses[0], run.requests[0], run.keyPair)
        assertSig0TransactionValid(run.responses[1], originalQuery, run.keyPair)
        assertEquals(2, run.protectedUdpSockets.size)
        assertNotSame(run.protectedUdpSockets[0], run.protectedUdpSockets[1])
        assertTrue(run.protectedTcpSockets.isEmpty())
    }

    @Test
    fun largeEdnsPaddingQueryUsesTcpThenRetriesOriginalOnceOnFreshSocket() {
        val originalQuery = queryWithPadding(targetSize = 8_192)
        assertFalse(assertIsValidTcpQuery(originalQuery).hasSig0)
        assertEquals(
            ADVERTISED_UDP_BYTES,
            readUnsignedShort(originalQuery, DnsTestMessages.queryQuestionEnd(originalQuery) + 3)
        )
        val run = runTcpScenario(originalQuery, signRetry = true)

        assertTrue(originalQuery.size > DnsMessageValidator.MAX_UDP_QUERY_BYTES)
        assertEquals(2, run.requests.size)
        assertFalse(run.requests[0].contentEquals(originalQuery))
        assertEquals(
            DnsMessageValidator.MAX_UDP_RESPONSE_BYTES,
            readUnsignedShort(run.requests[0], DnsTestMessages.queryQuestionEnd(run.requests[0]) + 3)
        )
        assertContentEquals(originalQuery, run.requests[1])
        assertEquals(DnsTransport.PLAINTEXT_TCP, run.outcome.transport)
        val returned = assertNotNull(run.outcome.response)
        assertContentEquals(run.responses[1], returned)
        assertSig0TransactionValid(run.responses[0], run.requests[0], run.keyPair)
        assertSig0TransactionValid(run.responses[1], originalQuery, run.keyPair)
        assertEquals(2, run.protectedTcpSockets.size)
        assertNotSame(run.protectedTcpSockets[0], run.protectedTcpSockets[1])
        assertTrue(run.protectedUdpSockets.isEmpty())
    }

    @Test
    fun tcpSig0RetryReturnsUnavailableWhenTheOriginalQueryGetsAnUnsignedReply() {
        val originalQuery = queryWithPadding(targetSize = 8_192)
        val run = runTcpScenario(originalQuery, signRetry = false)

        assertEquals(2, run.requests.size)
        assertFalse(run.requests[0].contentEquals(originalQuery))
        assertContentEquals(originalQuery, run.requests[1])
        assertSig0TransactionValid(run.responses[0], run.requests[0], run.keyPair)
        assertFalse(DnsMessageValidator.hasSig0Response(
            run.responses[1],
            assertIsValidTcpQuery(originalQuery)
        ))
        assertNull(run.outcome.response)
        assertEquals(DnsTransport.UNAVAILABLE, run.outcome.transport)
        assertEquals(2, run.protectedTcpSockets.size)
        assertNotSame(run.protectedTcpSockets[0], run.protectedTcpSockets[1])
    }

    @Test
    fun dohClientConstructionExceptionCountsOnceAndCancellationDoesNotCount() = runBlocking {
        var clientConstructionAttempts = 0
        val (resolver, state) = newDohResolver { _, _ ->
            clientConstructionAttempts++
            if (clientConstructionAttempts == 2) {
                throw CancellationException("cancel the DoH lookup")
            }
            throw IllegalStateException("DoH client construction failed")
        }

        assertEquals(DnsTransport.UNAVAILABLE, resolveDohAttempt(resolver, state).transport)
        assertEquals(1, clientConstructionAttempts)
        assertFailsWith<CancellationException> { resolveDohAttempt(resolver, state) }
        assertEquals(2, clientConstructionAttempts)
        assertEquals(DnsTransport.UNAVAILABLE, resolveDohAttempt(resolver, state).transport)
        assertEquals(3, clientConstructionAttempts)
        assertEquals(DnsTransport.UNAVAILABLE, resolveDohAttempt(resolver, state).transport)
        assertEquals(4, clientConstructionAttempts)

        assertEquals(DnsTransport.UNAVAILABLE, resolveDohAttempt(resolver, state).transport)
        assertEquals(4, clientConstructionAttempts)
    }

    @Test
    fun nullDohResponsesCountOncePerLookup() = runBlocking {
        var dohRequests = 0
        var clientLookups = 0
        val client = OkHttpClient.Builder()
            .addInterceptor { chain ->
                dohRequests++
                Response.Builder()
                    .request(chain.request())
                    .protocol(Protocol.HTTP_1_1)
                    .code(503)
                    .message("Unavailable")
                    .body(ByteArray(0).toResponseBody())
                    .build()
            }
            .build()
        val (resolver, state) = newDohResolver { _, _ ->
            clientLookups++
            client
        }

        repeat(3) { index ->
            assertEquals(DnsTransport.UNAVAILABLE, resolveDohAttempt(resolver, state).transport)
            assertEquals(index + 1, dohRequests)
            assertEquals(index + 1, clientLookups)
        }

        assertEquals(DnsTransport.UNAVAILABLE, resolveDohAttempt(resolver, state).transport)
        assertEquals(3, dohRequests)
        assertEquals(3, clientLookups)
    }

    private data class ResolverRun(
        val outcome: DnsResolutionOutcome,
        val requests: List<ByteArray>,
        val responses: List<ByteArray>,
        val keyPair: KeyPair,
        val protectedUdpSockets: List<DatagramSocket>,
        val protectedTcpSockets: List<Socket>
    )

    @Test
    fun pooledUdpRejectsDelayedDuplicatesAndResetForcesNewProtectedSocket() {
        val loopback = InetAddress.getByName("127.0.0.1")
        DatagramSocket(0, loopback).use { server ->
            server.soTimeout = 4_000
            val endpoint = DnsUdpUpstreamEndpoint(loopback, server.localPort)
            val sockets = CopyOnWriteArrayList<DatagramSocket>()
            val (resolver, state) = newResolver(endpoint, sockets, mutableListOf())
            val query = assertIsValidUdpQuery(DnsTestMessages.query(name = QUERY_NAME))
            val listener = FutureTask {
                var first = byteArrayOf()
                repeat(3) { index ->
                    val packet = DatagramPacket(ByteArray(512), 512)
                    server.receive(packet)
                    val wire = packet.data.copyOf(packet.length)
                    fun reply(response: ByteArray) {
                        server.send(DatagramPacket(response, response.size, packet.socketAddress))
                    }
                    if (index == 0) first = wire
                    if (index == 1) {
                        assertFalse(readUnsignedShort(first, 0) == readUnsignedShort(wire, 0))
                        reply(unsignedAnswer(first).apply { this[lastIndex] = 99 })
                    }
                    reply(unsignedAnswer(wire))
                }
            }
            thread(isDaemon = true) { listener.run() }
            try {
                repeat(2) { checkLookup(resolver, state, query, DnsTransport.PLAINTEXT_UDP) }
                assertEquals(1, sockets.size)
                resolver.clearIdleSockets()
                assertTrue(sockets.single().isClosed)
                checkLookup(resolver, state, query, DnsTransport.PLAINTEXT_UDP)
                assertEquals(2, sockets.size)
                listener.get(2, TimeUnit.SECONDS)
            } finally {
                resolver.clearIdleSockets()
            }
            assertTrue(sockets.all { it.isClosed })
        }
    }

    @Test
    fun pooledTcpReusesProtectedSocketAndReconnectsAfterPeerClose() {
        val loopback = InetAddress.getByName("127.0.0.1")
        ServerSocket(0, 2, loopback).use { server ->
            server.soTimeout = 4_000
            val endpoint = DnsUdpUpstreamEndpoint(loopback, server.localPort)
            val sockets = CopyOnWriteArrayList<Socket>()
            val (resolver, state) = newResolver(endpoint, mutableListOf(), sockets)
            val query = assertIsValidTcpQuery(queryWithPadding(4_300))
            val listener = FutureTask {
                for (count in listOf(2, 1)) {
                    server.accept().use { peer ->
                        peer.soTimeout = 2_000
                        repeat(count) {
                            val wire = requireNotNull(DnsTcpFrameCodec.readFrame(peer.getInputStream()))
                            DnsTcpFrameCodec.writeFrame(peer.getOutputStream(), unsignedAnswer(wire))
                        }
                    }
                }
            }
            thread(isDaemon = true) { listener.run() }
            try {
                repeat(2) { checkLookup(resolver, state, query, DnsTransport.PLAINTEXT_TCP) }
                assertEquals(1, sockets.size)
                checkLookup(resolver, state, query, DnsTransport.PLAINTEXT_TCP)
                listener.get(2, TimeUnit.SECONDS)
                assertEquals(2, sockets.size)
                assertTrue(sockets.first().isClosed)
            } finally {
                resolver.clearIdleSockets()
            }
            assertTrue(sockets.all { it.isClosed })
        }
    }

    private fun checkLookup(
        resolver: DnsUpstreamResolver,
        state: DnsStateSnapshot,
        query: ParsedDnsQuery,
        transport: DnsTransport
    ) = runBlocking {
        val now = System.nanoTime()
        val outcome = withTimeout(2_500L) {
            resolver.resolve(query, state, DnsRequestDeadline.fromReceivedAt(now, 2_000L),
                DnsDiagnosticMetrics().begin(now))
        }
        assertEquals(transport, outcome.transport)
        val response = assertNotNull(outcome.response)
        assertEquals(query.transactionId, readUnsignedShort(response, 0))
        assertEquals(7, response.last().toInt())
    }

    @Test
    fun poolExcludesBusyExpiredAndInvalidatedLeases() {
        val endpoint = DnsUdpUpstreamEndpoint(InetAddress.getByName("127.0.0.1"), 53)
        val (_, state) = newResolver(endpoint, mutableListOf(), mutableListOf())
        var now = 0L
        val pool = DnsPlaintextSocketPool<Socket>({ it.isClosed }, { _, socket -> socket.close() }, { now })
        fun borrow(snapshot: DnsStateSnapshot = state) =
            pool.acquire(snapshot, endpoint, fresh = false) { Socket() }.also { it.nextId() }
        val busy = borrow()
        val second = borrow()
        assertNotSame(busy.socket, second.socket)
        pool.release(second, true)
        val other = borrow(state.copy(underlyingNetworkGeneration = 2L))
        assertNotSame(second.socket, other.socket)
        pool.release(other, true)
        now = TimeUnit.SECONDS.toNanos(2)
        val fresh = borrow()
        assertTrue(second.socket.isClosed && other.socket.isClosed)
        pool.reset()
        pool.release(busy, true)
        pool.release(fresh, true)
        assertTrue(busy.socket.isClosed && fresh.socket.isClosed)
        val first = borrow()
        pool.release(first, true)
        repeat(7) {
            val same = borrow()
            assertTrue(same.socket === first.socket)
            pool.release(same, true)
        }
        assertTrue(first.socket.isClosed)
    }

    @Test
    fun retiredSocketCleanupDoesNotCloseNewGenerationSockets() {
        val endpoint = DnsUdpUpstreamEndpoint(InetAddress.getByName("127.0.0.1"), 53)
        val (_, state) = newResolver(endpoint, mutableListOf(), mutableListOf())
        val pool = DnsPlaintextSocketPool<Socket>({ it.isClosed }, { _, socket -> socket.close() })
        val old = pool.acquire(state, endpoint, fresh = false) { Socket() }
        old.nextId()
        pool.release(old, reusable = true)

        val retired = pool.retireIdle()
        assertFalse(old.socket.isClosed, "Retiring entries must not close sockets on the caller thread")
        val current = pool.acquire(state, endpoint, fresh = false) { Socket() }
        assertNotSame(old.socket, current.socket)
        current.nextId()
        pool.release(current, reusable = true)

        pool.closeRetired(retired)
        assertTrue(old.socket.isClosed)
        assertFalse(current.socket.isClosed, "Background cleanup must only close detached sockets")
        val reused = pool.acquire(state, endpoint, fresh = false) { Socket() }
        assertSame(current.socket, reused.socket)
        pool.release(reused, reusable = false)
    }

    private fun runUdpScenario(originalQuery: ByteArray, signRetry: Boolean): ResolverRun {
        val query = assertIsValidUdpQuery(originalQuery)
        val loopback = InetAddress.getByName("127.0.0.1")
        val upstreamSocket = DatagramSocket(0, loopback)
        val endpoint = DnsUdpUpstreamEndpoint(loopback, upstreamSocket.localPort)
        val keyPair = newEd25519KeyPair()
        val requests = CopyOnWriteArrayList<ByteArray>()
        val responses = CopyOnWriteArrayList<ByteArray>()
        val serverFailure = AtomicReference<Throwable?>()
        val listener = thread(name = "sig0-udp-upstream", isDaemon = true) {
            try {
                repeat(2) { index ->
                    val packet = DatagramPacket(
                        ByteArray(DnsMessageValidator.MAX_UDP_RESPONSE_BYTES),
                        DnsMessageValidator.MAX_UDP_RESPONSE_BYTES
                    )
                    upstreamSocket.receive(packet)
                    val wire = packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
                    requests.add(wire)
                    val response = if (index == 1 && !signRetry) {
                        unsignedAnswer(wire)
                    } else {
                        signedTransactionResponse(wire, keyPair)
                    }
                    responses.add(response)
                    upstreamSocket.send(
                        DatagramPacket(response, response.size, packet.address, packet.port)
                    )
                }
            } catch (failure: Throwable) {
                if (!upstreamSocket.isClosed) serverFailure.compareAndSet(null, failure)
            }
        }

        val protectedUdpSockets = CopyOnWriteArrayList<DatagramSocket>()
        val protectedTcpSockets = CopyOnWriteArrayList<Socket>()
        val (resolver, state) = newResolver(endpoint, protectedUdpSockets, protectedTcpSockets)
        val receivedAtNanos = System.nanoTime()
        val deadline = DnsRequestDeadline.fromReceivedAt(receivedAtNanos, timeoutMillis = 2_000L)
        val outcome = try {
            runBlocking {
                withTimeout(2_500L) {
                    resolver.resolve(
                        query = query,
                        dnsState = state,
                        deadline = deadline,
                        request = DnsDiagnosticMetrics().begin(receivedAtNanos)
                    )
                }
            }
        } finally {
            upstreamSocket.close()
            listener.join(1_000)
        }

        assertFalse(listener.isAlive, "The UDP responder should finish after both requests.")
        serverFailure.get()?.let { throw IllegalStateException("The UDP responder failed.", it) }
        return ResolverRun(
            outcome = outcome,
            requests = requests.map { it.copyOf() },
            responses = responses.map { it.copyOf() },
            keyPair = keyPair,
            protectedUdpSockets = protectedUdpSockets.toList(),
            protectedTcpSockets = protectedTcpSockets.toList()
        )
    }

    private fun runTcpScenario(originalQuery: ByteArray, signRetry: Boolean): ResolverRun {
        val query = assertIsValidTcpQuery(originalQuery)
        val loopback = InetAddress.getByName("127.0.0.1")
        val upstreamServer = ServerSocket(0, 2, loopback)
        val endpoint = DnsUdpUpstreamEndpoint(loopback, upstreamServer.localPort)
        val keyPair = newEd25519KeyPair()
        val requests = CopyOnWriteArrayList<ByteArray>()
        val responses = CopyOnWriteArrayList<ByteArray>()
        val serverFailure = AtomicReference<Throwable?>()
        val listener = thread(name = "sig0-tcp-upstream", isDaemon = true) {
            try {
                repeat(2) { index ->
                    upstreamServer.accept().use { connection ->
                        connection.soTimeout = 2_000
                        val wire = DnsTcpFrameCodec.readFrame(connection.getInputStream())
                            ?: error("The TCP client closed before sending a DNS query.")
                        requests.add(wire)
                        val response = if (index == 1 && !signRetry) {
                            unsignedAnswer(wire)
                        } else {
                            signedTransactionResponse(wire, keyPair)
                        }
                        responses.add(response)
                        DnsTcpFrameCodec.writeFrame(connection.getOutputStream(), response)
                    }
                }
            } catch (failure: Throwable) {
                if (!upstreamServer.isClosed) serverFailure.compareAndSet(null, failure)
            }
        }

        val protectedUdpSockets = CopyOnWriteArrayList<DatagramSocket>()
        val protectedTcpSockets = CopyOnWriteArrayList<Socket>()
        val (resolver, state) = newResolver(endpoint, protectedUdpSockets, protectedTcpSockets)
        val receivedAtNanos = System.nanoTime()
        val deadline = DnsRequestDeadline.fromReceivedAt(receivedAtNanos, timeoutMillis = 2_000L)
        val outcome = try {
            runBlocking {
                withTimeout(2_500L) {
                    resolver.resolve(
                        query = query,
                        dnsState = state,
                        deadline = deadline,
                        request = DnsDiagnosticMetrics().begin(receivedAtNanos)
                    )
                }
            }
        } finally {
            upstreamServer.close()
            listener.join(1_000)
        }

        assertFalse(listener.isAlive, "The TCP responder should finish after both connections.")
        serverFailure.get()?.let { throw IllegalStateException("The TCP responder failed.", it) }
        return ResolverRun(
            outcome = outcome,
            requests = requests.map { it.copyOf() },
            responses = responses.map { it.copyOf() },
            keyPair = keyPair,
            protectedUdpSockets = protectedUdpSockets.toList(),
            protectedTcpSockets = protectedTcpSockets.toList()
        )
    }

    private fun newResolver(
        endpoint: DnsUdpUpstreamEndpoint,
        protectedUdpSockets: MutableList<DatagramSocket>,
        protectedTcpSockets: MutableList<Socket>
    ): Pair<DnsUpstreamResolver, DnsStateSnapshot> {
        val state = DnsStateSnapshot(
            server = DnsServer(
                id = TEST_RESOLVER_ID,
                name = "Local SIG(0) test resolver",
                primaryIp = requireNotNull(endpoint.address.hostAddress),
                secondaryIp = null,
                allowPlaintextFallback = true,
                resolverMode = DnsResolverMode.CONFIGURED
            ),
            dohEndpoints = emptyList(),
            udpEndpoints = listOf(endpoint),
            udpPrimaryBackoff = UdpPrimaryBackoff(),
            resolverGeneration = 1,
            underlyingNetworkGeneration = 1L,
            systemDnsNetwork = null,
            policyAssembly = DomainPolicyAssembly(
                matcher = DomainMatcher { false },
                compiledBlocklistStatus = CompiledBlocklistStatus.NotConfigured
            )
        )
        val fence = DnsPlaintextFallbackFence()
        assertTrue(fence.applyStoredPolicy(TEST_RESOLVER_ID, 0, true))
        val resolver = DnsUpstreamResolver(
            plaintextFallbackFence = fence,
            protectUdpSocket = { socket ->
                protectedUdpSockets.add(socket)
                true
            },
            protectTcpSocket = { socket ->
                protectedTcpSockets.add(socket)
                true
            },
            getDohClient = { _, _ -> error("DoH is not used by this test.") },
            isCurrentDnsState = { it === state }
        )
        return resolver to state
    }

    private fun newDohResolver(
        getDohClient: (List<DnsDohEndpoint>, DnsDohEndpoint) -> OkHttpClient
    ): Pair<DnsUpstreamResolver, DnsStateSnapshot> {
        val endpoint = DnsDohEndpoint(
            url = "https://dns.example/dns-query",
            hostname = "dns.example",
            bootstrapAddresses = listOf("192.0.2.1"),
            isCustom = true
        )
        val state = DnsStateSnapshot(
            server = DnsServer(
                id = TEST_RESOLVER_ID,
                name = "DoH test resolver",
                primaryIp = "192.0.2.1",
                secondaryIp = null,
                allowPlaintextFallback = false,
                resolverMode = DnsResolverMode.CONFIGURED
            ),
            dohEndpoints = listOf(endpoint),
            udpEndpoints = emptyList(),
            udpPrimaryBackoff = UdpPrimaryBackoff(),
            resolverGeneration = 1,
            underlyingNetworkGeneration = 1L,
            systemDnsNetwork = null,
            policyAssembly = DomainPolicyAssembly(
                matcher = DomainMatcher { false },
                compiledBlocklistStatus = CompiledBlocklistStatus.NotConfigured
            )
        )
        val resolver = DnsUpstreamResolver(
            plaintextFallbackFence = DnsPlaintextFallbackFence(),
            protectUdpSocket = { true },
            protectTcpSocket = { true },
            getDohClient = getDohClient,
            isCurrentDnsState = { it === state }
        )
        resolver.resetBackoff(state.resolverGeneration, state.underlyingNetworkGeneration)
        return resolver to state
    }

    private suspend fun resolveDohAttempt(
        resolver: DnsUpstreamResolver,
        state: DnsStateSnapshot
    ): DnsResolutionOutcome {
        val receivedAtNanos = System.nanoTime()
        return resolver.resolve(
            query = assertIsValidUdpQuery(DnsTestMessages.query(name = QUERY_NAME)),
            dnsState = state,
            deadline = DnsRequestDeadline.fromReceivedAt(receivedAtNanos, timeoutMillis = 2_000L),
            request = DnsDiagnosticMetrics().begin(receivedAtNanos)
        )
    }

    private fun signedTransactionResponse(queryWire: ByteArray, keyPair: KeyPair): ByteArray {
        val rawPublicKey = rawEd25519PublicKey(keyPair)
        val keyRdata = uint16(0) + byteArrayOf(3, ED25519_DNSSEC_ALGORITHM.toByte()) + rawPublicKey
        val keyRecord = resourceRecord(
            owner = DnsTestMessages.encodedName(SIGNER_NAME),
            type = KEY_RR_TYPE,
            clazz = 1,
            ttl = 300,
            rdata = keyRdata
        )

        val responseWithoutSig0 = (unsignedAnswer(queryWire) + keyRecord).also {
            writeU16(it, 10, 1)
        }
        val nowSeconds = System.currentTimeMillis() / 1_000L
        val signaturePrefix = uint16(0) +
            byteArrayOf(ED25519_DNSSEC_ALGORITHM.toByte(), 0) +
            uint32(0L) +
            uint32(nowSeconds + 240L) +
            uint32((nowSeconds - 120L).coerceAtLeast(0L)) +
            uint16(keyTag(keyRdata)) +
            DnsTestMessages.encodedName(SIGNER_NAME)
        val signatureInput = signaturePrefix + queryWire + responseWithoutSig0
        val signer = Signature.getInstance("Ed25519").apply {
            initSign(keyPair.private)
            update(signatureInput)
        }
        val sig0Record = resourceRecord(
            owner = byteArrayOf(0),
            type = SIG_RR_TYPE,
            clazz = 255,
            ttl = 0,
            rdata = signaturePrefix + signer.sign()
        )
        return (responseWithoutSig0 + sig0Record).also { writeU16(it, 10, 2) }
    }

    private fun assertSig0TransactionValid(response: ByteArray, queryWire: ByteArray, keyPair: KeyPair) {
        val answerAndAuthorityCount = readUnsignedShort(response, 6) + readUnsignedShort(response, 8)
        var recordOffset = DnsTestMessages.queryQuestionEnd(response)
        repeat(answerAndAuthorityCount) {
            recordOffset = nextRecordOffset(response, recordOffset)
        }

        val keyFieldsOffset = skipWireName(response, recordOffset)
        assertEquals(KEY_RR_TYPE, readUnsignedShort(response, keyFieldsOffset))
        val keyDataOffset = keyFieldsOffset + DNS_RR_HEADER_BYTES
        val keyDataLength = readUnsignedShort(response, keyFieldsOffset + 8)
        val keyRdata = response.copyOfRange(keyDataOffset, keyDataOffset + keyDataLength)
        assertEquals(3, keyRdata[2].toInt() and 0xFF)
        assertEquals(ED25519_DNSSEC_ALGORITHM, keyRdata[3].toInt() and 0xFF)
        assertContentEquals(rawEd25519PublicKey(keyPair), keyRdata.copyOfRange(4, keyRdata.size))
        val expectedKeyTag = keyTag(keyRdata)
        recordOffset = nextRecordOffset(response, recordOffset)

        val sigRecordOffset = recordOffset
        val sigFieldsOffset = skipWireName(response, sigRecordOffset)
        assertEquals(SIG_RR_TYPE, readUnsignedShort(response, sigFieldsOffset))
        assertEquals(255, readUnsignedShort(response, sigFieldsOffset + 2))
        val sigDataOffset = sigFieldsOffset + DNS_RR_HEADER_BYTES
        val sigDataLength = readUnsignedShort(response, sigFieldsOffset + 8)
        val signatureOffset = sigDataOffset + sigDataLength - ED25519_SIGNATURE_BYTES
        assertTrue(signatureOffset >= sigDataOffset)
        val signaturePrefix = response.copyOfRange(sigDataOffset, signatureOffset)
        assertEquals(0, readUnsignedShort(signaturePrefix, 0))
        assertEquals(ED25519_DNSSEC_ALGORITHM, signaturePrefix[2].toInt() and 0xFF)
        assertEquals(expectedKeyTag, readUnsignedShort(signaturePrefix, 16))
        assertContentEquals(
            DnsTestMessages.encodedName(SIGNER_NAME),
            signaturePrefix.copyOfRange(SIG_FIXED_RDATA_BYTES, signaturePrefix.size)
        )
        assertEquals(response.size, nextRecordOffset(response, sigRecordOffset))

        val signature = response.copyOfRange(signatureOffset, sigDataOffset + sigDataLength)
        val responseWithoutSig0 = response.copyOfRange(0, sigRecordOffset).also {
            writeU16(it, 10, readUnsignedShort(it, 10) - 1)
        }
        val signedData = signaturePrefix + queryWire + responseWithoutSig0
        val verifier = Signature.getInstance("Ed25519").apply {
            initVerify(keyPair.public)
            update(signedData)
        }
        assertTrue(verifier.verify(signature), "The SIG(0) must verify RFC 2931 transaction data.")
    }

    private fun unsignedAnswer(queryWire: ByteArray): ByteArray =
        DnsTestMessages.responseWithAnswer(
            query = queryWire,
            type = 1,
            data = byteArrayOf(203.toByte(), 0, 113, 7),
            ttlSeconds = 60
        )

    private fun queryWithPadding(targetSize: Int): ByteArray {
        val query = DnsTestMessages.query(
            name = QUERY_NAME,
            edns = true,
            udpPayloadSize = ADVERTISED_UDP_BYTES
        )
        require(targetSize > query.size + 4)
        val optionOffset = query.size
        val paddingLength = targetSize - optionOffset - 4
        val paddedQuery = query.copyOf(targetSize)
        val optOffset = DnsTestMessages.queryQuestionEnd(query)
        writeU16(paddedQuery, optOffset + 9, paddingLength + 4)
        writeU16(paddedQuery, optionOffset, EDNS_PADDING_OPTION)
        writeU16(paddedQuery, optionOffset + 2, paddingLength)
        return paddedQuery
    }

    private fun assertIsValidUdpQuery(wire: ByteArray): ParsedDnsQuery =
        assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(wire)).query

    private fun assertIsValidTcpQuery(wire: ByteArray): ParsedDnsQuery =
        assertIs<DnsQueryParseResult.Valid>(
            DnsMessageValidator.parseQuery(wire, DnsTcpFrameCodec.MAX_DNS_MESSAGE_BYTES)
        ).query

    private fun newEd25519KeyPair(): KeyPair =
        KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    private fun rawEd25519PublicKey(keyPair: KeyPair): ByteArray =
        keyPair.public.encoded.takeLast(ED25519_PUBLIC_KEY_BYTES).toByteArray()

    private fun keyTag(keyRdata: ByteArray): Int {
        var checksum = 0
        keyRdata.forEachIndexed { index, byte ->
            val byteShift = if (index % 2 == 0) 8 else 0
            checksum += (byte.toInt() and 0xFF) shl byteShift
        }
        checksum += (checksum ushr 16) and 0xFFFF
        return checksum and 0xFFFF
    }

    private fun resourceRecord(
        owner: ByteArray,
        type: Int,
        clazz: Int,
        ttl: Long,
        rdata: ByteArray
    ): ByteArray = owner + uint16(type) + uint16(clazz) + uint32(ttl) + uint16(rdata.size) + rdata

    private fun nextRecordOffset(message: ByteArray, recordOffset: Int): Int {
        val fieldsOffset = skipWireName(message, recordOffset)
        val rdataLength = readUnsignedShort(message, fieldsOffset + 8)
        return fieldsOffset + DNS_RR_HEADER_BYTES + rdataLength
    }

    private fun skipWireName(message: ByteArray, nameOffset: Int): Int {
        var offset = nameOffset
        while (true) {
            val labelLength = message[offset].toInt() and 0xFF
            if (labelLength == 0) return offset + 1
            if (labelLength and 0xC0 == 0xC0) return offset + 2
            require(labelLength and 0xC0 == 0)
            offset += labelLength + 1
            require(offset <= message.size)
        }
    }


    private fun writeU16(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = (value ushr 8).toByte()
        bytes[offset + 1] = value.toByte()
    }

    private fun uint16(value: Int): ByteArray =
        byteArrayOf((value ushr 8).toByte(), value.toByte())

    private fun uint32(value: Long): ByteArray = byteArrayOf(
        (value ushr 24).toByte(),
        (value ushr 16).toByte(),
        (value ushr 8).toByte(),
        value.toByte()
    )

    private companion object {
        const val ADVERTISED_UDP_BYTES = 8_192
        const val DNS_RR_HEADER_BYTES = 10
        const val ED25519_DNSSEC_ALGORITHM = 15
        const val ED25519_PUBLIC_KEY_BYTES = 32
        const val ED25519_SIGNATURE_BYTES = 64
        const val EDNS_PADDING_OPTION = 12
        const val KEY_RR_TYPE = 25
        const val QUERY_NAME = "example.test"
        const val SIG_FIXED_RDATA_BYTES = 18
        const val SIG_RR_TYPE = 24
        const val SIGNER_NAME = "resolver.test"
        const val TEST_RESOLVER_ID = 7
    }
}
