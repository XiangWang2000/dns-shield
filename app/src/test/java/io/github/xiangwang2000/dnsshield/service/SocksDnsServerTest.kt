package io.github.xiangwang2000.dnsshield.service

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SocksDnsServerTest {
    private val dnsIpv4 = InetAddress.getByName(DnsVpnAddresses.IPV4_DNS).address
    private val dnsEndpoint = dnsIpv4 + byteArrayOf(0, 53)

    @Test
    fun requiresUsernamePasswordAndRejectsBadCredentials() {
        withServer { server ->
            connect(server).use { socket ->
                socket.getOutputStream().write(byteArrayOf(5, 1, 0))
                socket.getOutputStream().flush()
                assertContentEquals(byteArrayOf(5, 0xFF.toByte()), readBytes(socket, 2))
            }

            connect(server).use { socket ->
                assertEquals(1, authenticate(socket, "wrong", server.password))
                awaitClosed(socket)
            }
            connect(server).use { socket ->
                assertEquals(1, authenticate(socket, server.username, "wrong"))
                awaitClosed(socket)
            }
        }
    }

    @Test
    fun pipelinedHandshakeChecksCredentialsAndDestinationBeforeReadingDns() {
        val greeting = byteArrayOf(5, 1, 2)
        val request = byteArrayOf(5, 1, 0, 1)
        val frame = byteArrayOf(0, 2, 42, 43)
        val authenticated = byteArrayOf(5, 2, 1, 0)
        fun connectReply(status: Byte) = byteArrayOf(5, status, 0, 1, 0, 0, 0, 0, 0, 0)

        fun checkPipeline(password: String, endpoint: ByteArray, accepted: Boolean, expectedReply: ByteArray) {
            val credentials = byteArrayOf(1, 1) + "u".toByteArray() + byteArrayOf(1) + password.toByteArray()
            val input = DataInputStream((greeting + credentials + request + endpoint + frame).inputStream())
            val output = ByteArrayOutputStream()
            assertEquals(accepted, SocksDnsHandshake.negotiate(input, output, "u", "p"))
            assertContentEquals(expectedReply, output.toByteArray())
            assertContentEquals(if (password == "p") frame else request + endpoint + frame, input.readBytes())
        }

        checkPipeline("p", dnsEndpoint, true, authenticated + connectReply(0))
        checkPipeline("x", dnsEndpoint, false, byteArrayOf(5, 2, 1, 1))
        checkPipeline("p", dnsIpv4 + byteArrayOf(0, 54), false, authenticated + connectReply(2))
    }

    @Test
    fun onlyAcceptsConnectToVirtualDnsEndpoints() {
        withServer { server ->
            assertEquals(2, requestStatus(server, 1, 1, byteArrayOf(1, 1, 1, 1, 0, 53)))
            assertEquals(2, requestStatus(server, 1, 1, byteArrayOf(10, 0, 0, 1, 0, 53)))
            assertEquals(2, requestStatus(server, 1, 1, dnsIpv4 + byteArrayOf(0, 54)))
            assertEquals(0, requestStatus(server, 1, 1, dnsEndpoint))
            val dnsIpv6 = byteArrayOf(0xfd.toByte(), 0x29, 0x1a, 0x5d, 0x7c, 0x0d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
            assertEquals(0, requestStatus(server, 1, 4, dnsIpv6 + byteArrayOf(0, 53)))
            assertEquals(2, requestStatus(server, 1, 4, dnsIpv6.copyOf().also { it[15] = 2 } + byteArrayOf(0, 53)))
            assertEquals(2, requestStatus(server, 1, 4, dnsIpv6 + byteArrayOf(0, 54)))
            val mappedIpv4 = ByteArray(10) + byteArrayOf(-1, -1) + dnsIpv4
            assertEquals(2, requestStatus(server, 1, 4, mappedIpv4 + byteArrayOf(0, 53)))
            assertEquals(
                8,
                requestStatus(server, 1, 3, byteArrayOf(3) + "dns".toByteArray() + byteArrayOf(0, 53))
            )
            assertEquals(7, requestStatus(server, 3, 1, dnsEndpoint))
        }
    }

    @Test
    fun handlesMultipleFramesAndCallbackOnAnotherThread() {
        withServer(
            handler = { query, respond ->
                val callback = Thread({ respond(query.reversedArray()) }, "socks-test-callback").apply {
                    isDaemon = true
                    start()
                }
                callback.join(1_000)
            }
        ) { server ->
            connect(server).use { socket ->
                assertEquals(0, requestStatus(socket, server, 1, 1, dnsEndpoint))
                val first = byteArrayOf(1, 2, 3)
                val second = byteArrayOf(8, 7)
                DnsTcpFrameCodec.writeFrame(socket.getOutputStream(), first)
                DnsTcpFrameCodec.writeFrame(socket.getOutputStream(), second)
                assertContentEquals(first.reversedArray(), DnsTcpFrameCodec.readFrame(socket.getInputStream()))
                assertContentEquals(second.reversedArray(), DnsTcpFrameCodec.readFrame(socket.getInputStream()))
            }
        }
    }

    @Test
    fun writesLargeResponseAndContinuesServingFrames() {
        val response = ByteArray(48_000) { it.toByte() }
        withServer(handler = { _, respond -> respond(response) }) { server ->
            connect(server).use { socket ->
                assertEquals(0, requestStatus(socket, server, 1, 1, dnsEndpoint))
                val query = byteArrayOf(1, 2, 3)
                DnsTcpFrameCodec.writeFrame(socket.getOutputStream(), query)
                assertContentEquals(response, DnsTcpFrameCodec.readFrame(socket.getInputStream()))
                DnsTcpFrameCodec.writeFrame(socket.getOutputStream(), query)
                assertContentEquals(response, DnsTcpFrameCodec.readFrame(socket.getInputStream()))
            }
        }
    }

    @Test
    fun drainsResponseAfterClientHalfCloses() {
        withServer { server ->
            connect(server).use { socket ->
                assertEquals(0, requestStatus(socket, server, 1, 1, dnsEndpoint))
                val query = byteArrayOf(1, 9, 4)
                DnsTcpFrameCodec.writeFrame(socket.getOutputStream(), query)
                socket.shutdownOutput()
                assertContentEquals(query, DnsTcpFrameCodec.readFrame(socket.getInputStream()))
                assertNull(DnsTcpFrameCodec.readFrame(socket.getInputStream()))
            }
        }
    }

    @Test
    fun rejectsConnectionsAboveSessionCapacity() {
        withServer(maxSessions = 1, idleTimeoutMillis = 5_000) { server ->
            connect(server).use { first ->
                assertEquals(0, requestStatus(first, server, 1, 1, dnsEndpoint))
                try { connect(server).use { second -> awaitClosed(second) } }
                catch (_: ConnectException) { /* The OS may reject a full listener before accept. */ }
                val query = byteArrayOf(1, 2, 3)
                DnsTcpFrameCodec.writeFrame(first.getOutputStream(), query)
                assertContentEquals(query, DnsTcpFrameCodec.readFrame(first.getInputStream()))
            }
        }
    }

    @Test
    fun renewingOneSessionDoesNotPostponeAnotherHandlersDeadline() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        withServer(idleTimeoutMillis = 600, handler = { query, respond ->
            if (query[0] == 0.toByte()) {
                entered.countDown()
                release.await(4, TimeUnit.SECONDS)
            } else {
                respond(query)
            }
        }) { server ->
            connectWithStatus(server).use { active ->
                connectWithStatus(server).use { stalled ->
                    try {
                        DnsTcpFrameCodec.writeFrame(stalled.getOutputStream(), byteArrayOf(0, 1))
                        assertTrue(entered.await(2, TimeUnit.SECONDS))
                        repeat(5) {
                            Thread.sleep(160)
                            val query = byteArrayOf(1, it.toByte())
                            DnsTcpFrameCodec.writeFrame(active.getOutputStream(), query)
                            assertContentEquals(query, DnsTcpFrameCodec.readFrame(active.getInputStream()))
                        }
                        awaitClosed(stalled)
                        awaitClosed(active)
                    } finally {
                        release.countDown()
                    }
                }
            }
        }
    }

    @Test
    fun closesIdleAndMalformedFrameSessions() {
        withServer(idleTimeoutMillis = 150) { server ->
            connect(server).use { socket ->
                assertEquals(0, requestStatus(socket, server, 1, 1, dnsEndpoint))
                awaitClosed(socket)
            }
        }

        withServer { server ->
            connect(server).use { socket ->
                assertEquals(0, requestStatus(socket, server, 1, 1, dnsEndpoint))
                socket.getOutputStream().write(byteArrayOf(0, 0))
                socket.getOutputStream().flush()
                awaitClosed(socket)
            }
        }
    }

    @Test
    fun closesSlowDripFrameAtAbsoluteDeadline() {
        withServer(idleTimeoutMillis = 180) { server ->
            connect(server).use { socket ->
                assertEquals(0, requestStatus(socket, server, 1, 1, dnsEndpoint))
                val output = socket.getOutputStream()
                output.write(byteArrayOf(0, 5, 1))
                output.flush()
                Thread.sleep(100)
                try {
                    output.write(2)
                    output.flush()
                } catch (_: IOException) {
                }
                Thread.sleep(100)
                try {
                    output.write(3)
                    output.flush()
                } catch (_: IOException) {
                }
                awaitClosed(socket)
            }
        }
    }

    @Test
    fun closeUnblocksPendingHandshakeAndStopsListenerWithoutWaiting() {
        withServer(handler = { _, _ -> }, idleTimeoutMillis = 10_000) { server ->
            val loopback = InetAddress.getByName("127.0.0.1")
            val listenerAddress = InetSocketAddress(loopback, server.port)
            Socket().use { inFlightProbe ->
                Socket().use { refusalProbe ->
                    // Allocate both source ports while the listener owns its port, to avoid TCP self-connect.
                    val sourceAddress = InetSocketAddress(loopback, 0)
                    inFlightProbe.bind(sourceAddress)
                    inFlightProbe.soTimeout = 500
                    refusalProbe.bind(sourceAddress)

                    connect(server).use { socket ->
                        socket.getOutputStream().write(byteArrayOf(5, 1, 2))
                        socket.getOutputStream().flush()
                        assertContentEquals(byteArrayOf(5, 2), readBytes(socket, 2))
                        val username = server.username.toByteArray(Charsets.UTF_8)
                        socket.getOutputStream().write(byteArrayOf(1, username.size.toByte(), username[0]))
                        socket.getOutputStream().flush()

                        val started = System.nanoTime()
                        server.close()
                        val elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
                        assertTrue(elapsedMillis < 1_000, "close took " + elapsedMillis + "ms")
                        awaitClosed(socket)
                    }

                    // A blocked accept may still unwind after close returns. It must drop any raced connection.
                    try {
                        inFlightProbe.connect(listenerAddress, 500)
                        awaitClosed(inFlightProbe)
                    } catch (_: ConnectException) {
                        // The listener has already been released.
                    }
                    assertFailsWith<ConnectException> {
                        refusalProbe.connect(listenerAddress, 500)
                    }
                }
            }
        }
    }

    @Test
    fun timeoutCancellationFromBlockingHandlerDoesNotEscapeWorkerOrLeakSessionSlot() {
        val entered = CountDownLatch(1)
        val calls = AtomicInteger()
        val uncaught = ConcurrentLinkedQueue<Throwable>()
        withServer(
            handler = { query, respond ->
                Thread.currentThread().uncaughtExceptionHandler =
                    Thread.UncaughtExceptionHandler { _, failure -> uncaught.add(failure) }
                if (calls.incrementAndGet() == 1) {
                    entered.countDown()
                    runBlocking { withTimeout(400L) { awaitCancellation() } }
                } else {
                    respond(query)
                }
            },
            maxSessions = 1,
            idleTimeoutMillis = 3_000
        ) { server ->
            connect(server).use { first ->
                assertEquals(0, requestStatus(first, server, 1, 1, dnsEndpoint))
                DnsTcpFrameCodec.writeFrame(first.getOutputStream(), byteArrayOf(1, 2, 3))
                assertTrue(entered.await(1, TimeUnit.SECONDS))
                awaitClosed(first)
            }

            connectWithStatus(server).use { replacement ->
                val query = byteArrayOf(8, 7, 6)
                DnsTcpFrameCodec.writeFrame(replacement.getOutputStream(), query)
                assertContentEquals(query, DnsTcpFrameCodec.readFrame(replacement.getInputStream()))
            }
        }
        assertTrue(uncaught.isEmpty(), "Handler timeout escaped its session worker: $uncaught")
    }

    @Test
    fun closingServerInterruptsBlockingHandlerAndKeepsRestartUsable() {
        val entered = CountDownLatch(1)
        val interrupted = CountDownLatch(1)
        val uncaught = ConcurrentLinkedQueue<Throwable>()
        val server = SocksDnsServer(
            handler = { _, _ ->
                Thread.currentThread().uncaughtExceptionHandler =
                    Thread.UncaughtExceptionHandler { _, failure -> uncaught.add(failure) }
                entered.countDown()
                try {
                    CountDownLatch(1).await()
                } catch (failure: InterruptedException) {
                    interrupted.countDown()
                    throw failure
                }
            },
            maxSessions = 1,
            idleTimeoutMillis = 3_000
        )
        server.start()
        connect(server).use { socket ->
            assertEquals(0, requestStatus(socket, server, 1, 1, dnsEndpoint))
            DnsTcpFrameCodec.writeFrame(socket.getOutputStream(), byteArrayOf(2, 4, 6))
            assertTrue(entered.await(1, TimeUnit.SECONDS))
            server.close()
            awaitClosed(socket)
        }
        assertTrue(interrupted.await(1, TimeUnit.SECONDS), "close did not interrupt the blocked handler")
        assertTrue(uncaught.isEmpty(), "Server close interruption escaped its session worker: $uncaught")

        withServer { restarted ->
            connect(restarted).use { socket ->
                assertEquals(0, requestStatus(socket, restarted, 1, 1, dnsEndpoint))
                val query = byteArrayOf(5, 7, 9)
                DnsTcpFrameCodec.writeFrame(socket.getOutputStream(), query)
                assertContentEquals(query, DnsTcpFrameCodec.readFrame(socket.getInputStream()))
            }
        }
    }

    @Test
    fun handlerIoFailureDoesNotEscapeWorkerOrLeakSessionSlot() {
        val calls = AtomicInteger()
        val uncaught = ConcurrentLinkedQueue<Throwable>()
        withServer(
            handler = { query, respond ->
                Thread.currentThread().uncaughtExceptionHandler =
                    Thread.UncaughtExceptionHandler { _, failure -> uncaught.add(failure) }
                if (calls.incrementAndGet() == 1) throw IOException("upstream reset")
                respond(query)
            },
            maxSessions = 1,
            idleTimeoutMillis = 3_000
        ) { server ->
            connect(server).use { first ->
                assertEquals(0, requestStatus(first, server, 1, 1, dnsEndpoint))
                DnsTcpFrameCodec.writeFrame(first.getOutputStream(), byteArrayOf(1, 3, 5))
                awaitClosed(first)
            }

            connectWithStatus(server).use { replacement ->
                val query = byteArrayOf(2, 4, 8)
                DnsTcpFrameCodec.writeFrame(replacement.getOutputStream(), query)
                assertContentEquals(query, DnsTcpFrameCodec.readFrame(replacement.getInputStream()))
            }
        }
        assertTrue(uncaught.isEmpty(), "Handler I/O failure escaped its session worker: $uncaught")
    }

    @Test
    fun peerResetDuringHandlerDoesNotEscapeWorkerOrLeakSessionSlot() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val handlerFinished = CountDownLatch(1)
        val calls = AtomicInteger()
        val uncaught = ConcurrentLinkedQueue<Throwable>()
        withServer(
            handler = { query, respond ->
                Thread.currentThread().uncaughtExceptionHandler =
                    Thread.UncaughtExceptionHandler { _, failure -> uncaught.add(failure) }
                if (calls.incrementAndGet() == 1) {
                    entered.countDown()
                    release.await()
                    try {
                        respond(query)
                    } finally {
                        handlerFinished.countDown()
                    }
                } else {
                    respond(query)
                }
            },
            maxSessions = 1,
            idleTimeoutMillis = 3_000
        ) { server ->
            val first = connect(server)
            assertEquals(0, requestStatus(first, server, 1, 1, dnsEndpoint))
            DnsTcpFrameCodec.writeFrame(first.getOutputStream(), byteArrayOf(3, 6, 9))
            assertTrue(entered.await(1, TimeUnit.SECONDS))
            first.setSoLinger(true, 0)
            first.close()
            release.countDown()
            assertTrue(handlerFinished.await(1, TimeUnit.SECONDS), "handler did not finish after peer reset")

            connectWithStatus(server).use { replacement ->
                val query = byteArrayOf(7, 8, 9)
                DnsTcpFrameCodec.writeFrame(replacement.getOutputStream(), query)
                assertContentEquals(query, DnsTcpFrameCodec.readFrame(replacement.getInputStream()))
            }
        }
        assertTrue(uncaught.isEmpty(), "Peer reset escaped its session worker: $uncaught")
    }

    private fun connectWithStatus(server: SocksDnsServer): Socket {
        var lastFailure: IOException? = null
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
        while (System.nanoTime() < deadline) {
            val socket = try {
                connect(server)
            } catch (failure: IOException) {
                lastFailure = failure
                Thread.sleep(10)
                continue
            }
            try {
                assertEquals(0, requestStatus(socket, server, 1, 1, dnsEndpoint))
                return socket
            } catch (failure: IOException) {
                lastFailure = failure
                socket.close()
                Thread.sleep(10)
            }
        }
        throw AssertionError("Server did not accept a replacement session", lastFailure)
    }
    private fun requestStatus(
        server: SocksDnsServer,
        command: Int,
        addressType: Int,
        payload: ByteArray
    ): Int = connect(server).use { socket ->
        requestStatus(socket, server, command, addressType, payload)
    }

    private fun requestStatus(
        socket: Socket,
        server: SocksDnsServer,
        command: Int,
        addressType: Int,
        payload: ByteArray
    ): Int {
        assertEquals(0, authenticate(socket, server.username, server.password))
        socket.getOutputStream().write(byteArrayOf(5, command.toByte(), 0, addressType.toByte()) + payload)
        socket.getOutputStream().flush()
        val reply = readBytes(socket, 10)
        assertEquals(5, reply[0].toInt() and 0xFF)
        return reply[1].toInt() and 0xFF
    }

    private fun authenticate(socket: Socket, username: String, password: String): Int {
        val output = socket.getOutputStream()
        output.write(byteArrayOf(5, 1, 2))
        output.flush()
        assertContentEquals(byteArrayOf(5, 2), readBytes(socket, 2))

        val user = username.toByteArray(Charsets.UTF_8)
        val pass = password.toByteArray(Charsets.UTF_8)
        output.write(byteArrayOf(1, user.size.toByte()))
        output.write(user)
        output.write(pass.size)
        output.write(pass)
        output.flush()

        val reply = readBytes(socket, 2)
        assertEquals(1, reply[0].toInt() and 0xFF)
        return reply[1].toInt() and 0xFF
    }

    private fun readBytes(socket: Socket, count: Int): ByteArray =
        ByteArray(count).also { DataInputStream(socket.getInputStream()).readFully(it) }

    private fun awaitClosed(socket: Socket) {
        try {
            assertEquals(-1, socket.getInputStream().read())
        } catch (_: SocketException) {
            // A peer reset also proves the session socket was closed.
        }
    }

    private fun connect(server: SocksDnsServer): Socket =
        Socket().apply {
            soTimeout = 2_000
            connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), server.port), 1_000)
        }

    private fun withServer(
        handler: (ByteArray, (ByteArray) -> Unit) -> Unit = { query, respond -> respond(query) },
        maxSessions: Int = 32,
        idleTimeoutMillis: Int = 1_000,
        block: (SocksDnsServer) -> Unit
    ) {
        SocksDnsServer(handler, maxSessions, idleTimeoutMillis).use { server ->
            server.start()
            block(server)
        }
    }
}
