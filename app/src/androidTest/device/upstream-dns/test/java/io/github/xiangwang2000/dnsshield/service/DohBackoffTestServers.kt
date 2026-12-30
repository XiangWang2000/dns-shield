package io.github.xiangwang2000.dnsshield.service

import androidx.test.platform.app.InstrumentationRegistry
import io.github.xiangwang2000.dnsshield.BuildConfig
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

internal const val BACKOFF_PRIMARY_IP = "127.0.0.2"
internal const val BACKOFF_SERVER_TIMEOUT_MILLIS = 10_000
private const val SERVER_BACKLOG = MAX_CONCURRENT_DNS_QUERIES
private const val MAX_HTTP_HEADER_BYTES = 16 * 1024

internal class LocalTlsDohServer(
    bindAddress: String,
    requestedPort: Int,
    private val answer: ((ByteArray) -> ByteArray)?,
    private val holdFirstResponse: Boolean = false,
    private val waitForClientClose: Boolean = false,
    private val keepAlive: Boolean = false
) : Closeable {
    val connectionCount = AtomicInteger()
    val requestCount = AtomicInteger()
    val firstRequest = CountDownLatch(1)
    val firstResponseHeld = CountDownLatch(1)
    val clientClosed = CountDownLatch(1)
    val failure = AtomicReference<Throwable?>()
    private val releaseFirst = CountDownLatch(if (holdFirstResponse) 1 else 0)
    private val running = AtomicBoolean(true)
    private val handlers = Executors.newCachedThreadPool()
    private val serverSocket: SSLServerSocket
    private val acceptor: Thread

    val port: Int
        get() = serverSocket.localPort

    init {
        val serverContext = upstreamTestServerContext(InstrumentationRegistry.getInstrumentation().context)
        serverSocket = serverContext.serverSocketFactory.createServerSocket(
            requestedPort,
            SERVER_BACKLOG,
            InetAddress.getByName(bindAddress)
        ) as SSLServerSocket
        acceptor = Thread {
            while (running.get()) {
                try {
                    val connection = serverSocket.accept() as SSLSocket
                    handlers.execute { handle(connection) }
                } catch (_: SocketTimeoutException) {
                    // Check the close flag again.
                } catch (exception: IOException) {
                    if (running.get()) failure.set(exception)
                }
            }
        }.apply {
            name = "upstream-dns-local-doh-accept"
            isDaemon = true
            start()
        }
    }

    private fun readHttpRequestBody(input: InputStream): ByteArray? {
        val headerBytes = ByteArrayOutputStream()
        val delimiter = byteArrayOf(13, 10, 13, 10)
        var matched = 0
        while (matched < delimiter.size) {
            val value = input.read()
            if (value < 0 && keepAlive && headerBytes.size() == 0) return null
            if (value < 0) throw IOException("EOF before the HTTP request headers ended")
            headerBytes.write(value)
            matched = when {
                value == delimiter[matched].toInt() -> matched + 1
                value == delimiter[0].toInt() -> 1
                else -> 0
            }
            if (headerBytes.size() > MAX_HTTP_HEADER_BYTES) {
                throw IOException("HTTP request headers exceeded the test limit")
            }
        }
        val headers = String(headerBytes.toByteArray(), Charsets.ISO_8859_1)
        val contentLength = headers.lineSequence()
            .firstOrNull { it.startsWith("Content-Length:", ignoreCase = true) }
            ?.substringAfter(":")
            ?.trim()
            ?.toIntOrNull()
            ?: throw IOException("The DoH request did not include Content-Length")
        val body = ByteArray(contentLength)
        var offset = 0
        while (offset < body.size) {
            val count = input.read(body, offset, body.size - offset)
            if (count < 0) throw IOException("EOF before the DoH request body ended")
            offset += count
        }
        return body
    }

    private fun handle(connection: SSLSocket) {
        try {
            connection.use {
                it.soTimeout = BACKOFF_SERVER_TIMEOUT_MILLIS
                connectionCount.incrementAndGet()
                it.startHandshake()
                do {
                    val query = readHttpRequestBody(it.inputStream) ?: return
                    val requestNumber = requestCount.incrementAndGet()
                    firstRequest.countDown()
                    if (holdFirstResponse && requestNumber == 1) {
                        firstResponseHeld.countDown()
                        if (!releaseFirst.await(BACKOFF_SERVER_TIMEOUT_MILLIS.toLong(), TimeUnit.MILLISECONDS)) {
                            throw SocketTimeoutException("Test did not release the held DoH response")
                        }
                    }
                    val responseBody = answer?.invoke(query)
                    val status = if (responseBody == null) 503 else 200
                    val statusText = if (status == 200) "OK" else "Service Unavailable"
                    val header = "HTTP/1.1 $status $statusText\r\n" +
                        "Content-Length: ${responseBody?.size ?: 0}\r\n" +
                        "Content-Type: application/dns-message\r\n" +
                        if (waitForClientClose || keepAlive) "\r\n" else "Connection: close\r\n\r\n"
                    val headers = header.toByteArray(Charsets.US_ASCII)
                    it.outputStream.write(if (responseBody == null) headers else headers + responseBody)
                    it.outputStream.flush()
                    if (waitForClientClose) {
                        check(it.inputStream.read() == -1) { "Expected TLS close after the response" }
                        clientClosed.countDown()
                    }
                } while (keepAlive)
            }
        } catch (exception: Exception) {
            if (running.get()) failure.compareAndSet(null, exception)
        }
    }

    fun releaseFirstResponse() {
        releaseFirst.countDown()
    }

    override fun close() {
        running.set(false)
        releaseFirst.countDown()
        try {
            serverSocket.close()
        } catch (_: IOException) {
        }
        handlers.shutdownNow()
        acceptor.interrupt()
        acceptor.join(1_000)
    }
}

internal class PlaintextUdpCounter(
    private val expectedDomains: Set<String>? = null,
    private val answer: ((ByteArray) -> ByteArray)? = null
) : Closeable {
    val queryCount = AtomicInteger()
    private val queryCountsByDomain = ConcurrentHashMap<String, AtomicInteger>()
    val failure = AtomicReference<Throwable?>()
    private val running = AtomicBoolean(true)
    private val socket = DatagramSocket(null).apply {
        reuseAddress = true
        bind(InetSocketAddress(InetAddress.getByName(BACKOFF_PRIMARY_IP), BuildConfig.DNS_UPSTREAM_PORT))
        soTimeout = 200
    }
    private val worker = Thread {
        while (running.get()) {
            val packet = DatagramPacket(ByteArray(2048), 2048)
            try {
                socket.receive(packet)
                val query = packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
                val parsed = DnsMessageValidator.parseQuery(query) as? DnsQueryParseResult.Valid
                val domainName = parsed?.query?.question?.domainName
                if (expectedDomains == null || domainName?.let(expectedDomains::contains) == true) {
                    queryCount.incrementAndGet()
                    domainName?.let { queryCountsByDomain.computeIfAbsent(it) { AtomicInteger() }.incrementAndGet() }
                    answer?.invoke(query)?.let { response ->
                        socket.send(DatagramPacket(response, response.size, packet.address, packet.port))
                    }
                }
            } catch (_: SocketTimeoutException) {
                // Check the close flag again.
            } catch (exception: IOException) {
                if (running.get()) failure.set(exception)
            }
        }
    }.apply {
        name = "upstream-dns-strict-plaintext-counter"
        isDaemon = true
        start()
    }

    fun queryCount(domain: String): Int = queryCountsByDomain[domain]?.get() ?: 0

    override fun close() {
        running.set(false)
        socket.close()
        worker.join(1_000)
    }
}

internal class PlaintextTcpCounter(
    private val expectedDomains: Set<String>? = null
) : Closeable {
    val connectionCount = AtomicInteger()
    val queryCount = AtomicInteger()
    val failure = AtomicReference<Throwable?>()
    private val running = AtomicBoolean(true)
    private val server = ServerSocket().apply {
        reuseAddress = true
        soTimeout = 200
        bind(
            InetSocketAddress(InetAddress.getByName(BACKOFF_PRIMARY_IP), BuildConfig.DNS_UPSTREAM_PORT),
            SERVER_BACKLOG
        )
    }
    private val activeClient = AtomicReference<Socket?>()
    private val worker = Thread {
        while (running.get()) {
            try {
                val client = server.accept()
                activeClient.set(client)
                connectionCount.incrementAndGet()
                client.use {
                    it.soTimeout = BACKOFF_SERVER_TIMEOUT_MILLIS
                    val input = DataInputStream(it.getInputStream())
                    val length = input.readUnsignedShort()
                    if (length in 12..DnsTcpFrameCodec.MAX_DNS_MESSAGE_BYTES) {
                        val query = ByteArray(length)
                        input.readFully(query)
                        val parsed = DnsMessageValidator.parseQuery(query) as? DnsQueryParseResult.Valid
                        if (expectedDomains == null || parsed?.query?.question?.domainName?.let(expectedDomains::contains) == true) {
                            queryCount.incrementAndGet()
                        }
                    }
                }
                activeClient.set(null)
            } catch (_: SocketTimeoutException) {
                // Check the close flag again.
            } catch (exception: IOException) {
                activeClient.set(null)
                if (running.get()) failure.compareAndSet(null, exception)
            }
        }
    }.apply {
        name = "upstream-dns-strict-plaintext-tcp-counter"
        isDaemon = true
        start()
    }

    override fun close() {
        running.set(false)
        runCatching { activeClient.getAndSet(null)?.close() }
            .onFailure { android.util.Log.w("UpstreamDns", "Could not close the test TCP client") }
        runCatching { server.close() }
            .onFailure { android.util.Log.w("UpstreamDns", "Could not close the test TCP server") }
        worker.join(1_000)
    }
}
