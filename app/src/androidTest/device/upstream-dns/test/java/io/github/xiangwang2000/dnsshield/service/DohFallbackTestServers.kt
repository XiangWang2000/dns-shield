package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import io.github.xiangwang2000.dnsshield.BuildConfig
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLException
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue

internal const val TLS_FALLBACK_RESOLVER_IP = "127.0.0.2"
internal const val TLS_FALLBACK_QUERY_TIMEOUT_MILLIS = 12_000
private const val SERVER_TIMEOUT_MILLIS = 8_000

internal class RejectingTlsServer(
    testContext: Context,
    private val handshakeDelayMillis: Long,
    private val expectedConnections: Int = 1,
    resolverIp: String = TLS_FALLBACK_RESOLVER_IP
) : Closeable {
    private val firstAccepted = CountDownLatch(1)
    private val allAccepted = CountDownLatch(expectedConnections)
    private val allHandshakesFinished = CountDownLatch(expectedConnections)
    private val handshakeFailure = AtomicReference<Throwable?>()
    private val handshakeSucceeded = AtomicBoolean(false)
    private val serverSocket: SSLServerSocket
    private val worker: Thread
    val port: Int
        get() = serverSocket.localPort

    init {
        val sslContext = upstreamTestServerContext(testContext)
        serverSocket = sslContext.serverSocketFactory.createServerSocket(
            0,
            expectedConnections,
            InetAddress.getByName(resolverIp)
        ) as SSLServerSocket
        worker = Thread {
            for (connectionIndex in 0 until expectedConnections) {
                var client: SSLSocket? = null
                try {
                    client = serverSocket.accept() as SSLSocket
                    firstAccepted.countDown()
                    allAccepted.countDown()
                    client.soTimeout = SERVER_TIMEOUT_MILLIS
                    if (connectionIndex == 0 && handshakeDelayMillis > 0L) Thread.sleep(handshakeDelayMillis)
                    client.startHandshake()
                    handshakeSucceeded.set(true)
                } catch (_: InterruptedException) {
                    // The test closed the server while the controlled handshake delay was active.
                    break
                } catch (exception: SSLException) {
                    handshakeFailure.set(exception)
                } catch (exception: IOException) {
                    if (!serverSocket.isClosed) handshakeFailure.set(exception)
                } finally {
                    try {
                        client?.close()
                    } catch (_: IOException) {
                    }
                    allHandshakesFinished.countDown()
                }
            }
        }.apply {
            name = "upstream-dns-rejecting-tls-server"
            isDaemon = true
            start()
        }
    }

    fun assertClientConnected() {
        assertTrue("DoH client never connected to the local TLS endpoint",
            firstAccepted.await(SERVER_TIMEOUT_MILLIS.toLong(), TimeUnit.MILLISECONDS))
    }

    fun assertClientRejectedCertificate() {
        assertClientConnected()
        assertTrue("TLS handshake did not finish after the test certificate was presented",
            allHandshakesFinished.await(SERVER_TIMEOUT_MILLIS.toLong(), TimeUnit.MILLISECONDS))
        assertFalse("The client accepted the untrusted test certificate", handshakeSucceeded.get())
        assertNotNull("Expected the client to reject the self-signed test certificate", handshakeFailure.get())
    }

    fun assertAwaitingLastConnection() {
        assertEquals("Unexpected TLS connection before the post-handoff query", 1L, allAccepted.count)
    }

    fun assertExpectedConnectionsCompleted() {
        assertTrue("Post-handoff DoH did not open a fresh TLS connection",
            allAccepted.await(SERVER_TIMEOUT_MILLIS.toLong(), TimeUnit.MILLISECONDS))
        assertTrue("TLS handshakes did not finish after the network handoff",
            allHandshakesFinished.await(SERVER_TIMEOUT_MILLIS.toLong(), TimeUnit.MILLISECONDS))
        assertFalse("The client accepted the untrusted test certificate", handshakeSucceeded.get())
        assertNotNull("Expected the client to reject the self-signed test certificate", handshakeFailure.get())
    }

    override fun close() {
        try {
            serverSocket.close()
        } catch (_: IOException) {
        }
        worker.interrupt()
        worker.join(1_000)
    }
}

internal class FakeUdpDnsServer(
    private val expectedDomain: String,
    resolverIp: String = TLS_FALLBACK_RESOLVER_IP
) : Closeable {
    private val running = AtomicBoolean(true)
    private val requestReceived = CountDownLatch(1)
    private val socket = DatagramSocket(null).apply {
        reuseAddress = true
        bind(InetSocketAddress(InetAddress.getByName(resolverIp), BuildConfig.DNS_UPSTREAM_PORT))
        soTimeout = 200
    }
    val targetQueryCount = AtomicInteger(0)
    val backgroundQueryCount = AtomicInteger(0)
    val failure = AtomicReference<IOException?>()
    private val worker = Thread {
        while (running.get()) {
            val packet = DatagramPacket(ByteArray(2048), 2048)
            try {
                socket.receive(packet)
                val query = packet.data.copyOf(packet.length)
                if (dnsQuestionName(query)?.equals(expectedDomain, ignoreCase = true) == true) {
                    targetQueryCount.incrementAndGet()
                    requestReceived.countDown()
                } else {
                    backgroundQueryCount.incrementAndGet()
                }
                val response = buildDnsResponse(query)
                socket.send(DatagramPacket(response, response.size, packet.socketAddress))
            } catch (_: SocketTimeoutException) {
                // Recheck the close flag.
            } catch (exception: IOException) {
                if (running.get()) failure.set(exception)
            }
        }
    }.apply {
        name = "upstream-dns-fake-udp-dns"
        isDaemon = true
        start()
    }

    fun awaitQuery(): Boolean = requestReceived.await(TLS_FALLBACK_QUERY_TIMEOUT_MILLIS.toLong(), TimeUnit.MILLISECONDS)

    override fun close() {
        running.set(false)
        socket.close()
        worker.join(1_000)
    }
}

private fun buildDnsResponse(query: ByteArray): ByteArray {
    val isAQuery = query.size >= 4 &&
        (query[query.size - 4].toInt() and 0xff) == 0 &&
        (query[query.size - 3].toInt() and 0xff) == 1
    val output = ByteArrayOutputStream()
    output.write(query.copyOfRange(0, 2))
    output.write(byteArrayOf(
        0x81.toByte(), 0x80.toByte(), 0, 1, 0,
        if (isAQuery) 0x01 else 0x00,
        0, 0, 0, 0
    ))
    output.write(query.copyOfRange(12, query.size))
    if (isAQuery) {
        output.write(byteArrayOf(0xc0.toByte(), 0x0c, 0x00, 0x01, 0x00, 0x01))
        output.write(byteArrayOf(0x00, 0x00, 0x00, 0x3c, 0x00, 0x04))
        output.write(byteArrayOf(192.toByte(), 0, 2, 53))
    }
    return output.toByteArray()
}

private fun dnsQuestionName(query: ByteArray): String? {
    if (query.size <= 12) return null
    val labels = mutableListOf<String>()
    var offset = 12
    while (offset < query.size) {
        val length = query[offset++].toInt() and 0xff
        if (length == 0) return labels.joinToString(".")
        if (length >= 64 || offset + length > query.size) return null
        labels += String(query, offset, length, Charsets.US_ASCII)
        offset += length
    }
    return null
}
