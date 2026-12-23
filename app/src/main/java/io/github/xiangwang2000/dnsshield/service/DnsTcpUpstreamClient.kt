package io.github.xiangwang2000.dnsshield.service

import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine

internal object DnsTcpUpstreamClient {
    private const val DEFAULT_ATTEMPT_TIMEOUT_MILLIS = 3_000L
    private const val LENGTH_PREFIX_BYTES = 2

    suspend fun query(
        socket: Socket,
        query: ParsedDnsQuery,
        server: InetAddress,
        port: Int = 53,
        deadline: DnsRequestDeadline,
        attemptTimeoutMillis: Long = DEFAULT_ATTEMPT_TIMEOUT_MILLIS,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
        prepareSocket: (Socket) -> Boolean = { true },
        sendQueryFrame: (Socket, ByteArray) -> Boolean = { candidate, frame ->
            candidate.getOutputStream().apply {
                write(frame)
                flush()
            }
            true
        },
        sendQueryBuffers: ((Socket, Array<ByteBuffer>) -> Boolean)? = null,
        transactionIdSource: () -> Int = DnsMessageValidator::nextPlaintextTransactionId,
        requireSig0Response: Boolean = false,
        reuseConnectedSocket: Boolean = false
    ): ByteArray? {
        val startedAtNanos = System.nanoTime()
        val remainingMillis = deadline.remainingMillis(startedAtNanos)
        val timeoutMillis = minOf(remainingMillis, attemptTimeoutMillis)
        if (timeoutMillis <= 0L) return null
        val attemptDeadlineNanos = minOf(
            deadline.deadlineNanos,
            startedAtNanos + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
        )

        return suspendCancellableCoroutine { continuation ->
            continuation.invokeOnCancellation {
                val _ = runCatching { socket.close() }
            }
            ioDispatcher.dispatch(continuation.context, Runnable {
                if (!continuation.isActive) return@Runnable
                val result = runCatching {
                    queryUntilDeadline(
                        socket,
                        query,
                        server,
                        port,
                        attemptDeadlineNanos,
                        prepareSocket,
                        sendQueryFrame,
                        sendQueryBuffers,
                        transactionIdSource,
                        requireSig0Response,
                        reuseConnectedSocket
                    )
                }
                if (continuation.isActive) continuation.resumeWith(result)
            })
        }
    }

    /** Blocking variant retained for precise socket-level tests. */
    fun queryBlocking(
        socket: Socket,
        query: ParsedDnsQuery,
        server: InetAddress,
        port: Int = 53,
        timeoutMillis: Int = DEFAULT_ATTEMPT_TIMEOUT_MILLIS.toInt(),
        prepareSocket: (Socket) -> Boolean = { true },
        sendQueryFrame: (Socket, ByteArray) -> Boolean = { candidate, frame ->
            candidate.getOutputStream().apply {
                write(frame)
                flush()
            }
            true
        },
        sendQueryBuffers: ((Socket, Array<ByteBuffer>) -> Boolean)? = null,
        transactionIdSource: () -> Int = DnsMessageValidator::nextPlaintextTransactionId
    ): ByteArray? {
        if (timeoutMillis <= 0) return null
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis.toLong())
        return queryUntilDeadline(
            socket,
            query,
            server,
            port,
            deadlineNanos,
            prepareSocket,
            sendQueryFrame,
            sendQueryBuffers,
            transactionIdSource
        )
    }

    private fun queryUntilDeadline(
        socket: Socket,
        query: ParsedDnsQuery,
        server: InetAddress,
        port: Int,
        deadlineNanos: Long,
        prepareSocket: (Socket) -> Boolean,
        sendQueryFrame: (Socket, ByteArray) -> Boolean,
        sendQueryBuffers: ((Socket, Array<ByteBuffer>) -> Boolean)?,
        transactionIdSource: () -> Int,
        requireSig0Response: Boolean = false,
        reuseConnectedSocket: Boolean = false
    ): ByteArray? {
        val querySize = query.wire.size
        if (querySize !in 12..DnsTcpFrameCodec.MAX_DNS_MESSAGE_BYTES) return null
        // Android VpnService.protect needs an allocated descriptor before connect.
        if (!socket.isBound) socket.bind(InetSocketAddress(0))
        if (!prepareSocket(socket)) return null

        val initialTimeout = remainingTimeoutMillis(deadlineNanos) ?: return null
        try {
            val target = InetSocketAddress(server, port)
            if (!reuseConnectedSocket) {
                socket.connect(target, initialTimeout)
            } else if (!socket.isConnected || socket.remoteSocketAddress != target) {
                return null
            }
        } catch (_: SocketTimeoutException) {
            return null
        }
        if (remainingTimeoutMillis(deadlineNanos) == null) return null

        val preserveQueryWire = requireSig0Response || query.hasSig0
        val upstreamTransactionId = if (preserveQueryWire) {
            query.transactionId
        } else {
            transactionIdSource() and 0xFFFF
        }
        val queryBuffers = gatheredQueryBuffers(query, querySize, upstreamTransactionId, preserveQueryWire)
        val sent = if (sendQueryBuffers != null) {
            sendQueryBuffers(socket, queryBuffers)
        } else {
            sendQueryFrame(socket, materializeFrame(queryBuffers))
        }
        if (!sent) return null

        val input = socket.getInputStream()
        val lengthPrefix = ByteArray(LENGTH_PREFIX_BYTES)
        if (!readFully(input, socket, lengthPrefix, deadlineNanos)) return null
        val responseLength = readUnsignedShort(lengthPrefix, 0)
        if (responseLength !in 12..DnsMessageValidator.MAX_DNS_RESPONSE_BYTES) return null

        val response = ByteArray(responseLength)
        if (!readFully(input, socket, response, deadlineNanos)) return null
        val validation = DnsMessageValidator.validateResponse(response, query, upstreamTransactionId)
        if (!validation.isValid) return null
        return finishPlaintextDnsResponse(
            response = response,
            query = query,
            sentQueryMatchesOriginal = {
                DnsMessageValidator.sentPlaintextQueryMatchesOriginal(query, upstreamTransactionId, preserveQueryWire)
            },
            hasSig0 = validation.hasSig0,
            requireSig0Response = requireSig0Response
        ) {
            DnsSig0RetryRequired(DnsUdpUpstreamEndpoint(server, port), DnsTransport.PLAINTEXT_TCP, deadlineNanos)
        }
    }

    private fun gatheredQueryBuffers(
        query: ParsedDnsQuery,
        querySize: Int,
        upstreamTransactionId: Int,
        preserveQueryWire: Boolean
    ): Array<ByteBuffer> {
        if (preserveQueryWire) {
            return arrayOf(
                ByteBuffer.wrap(byteArrayOf((querySize ushr 8).toByte(), querySize.toByte())),
                querySlice(query.wire, 0, querySize)
            )
        }

        val lengthAndTransactionId = ByteBuffer.wrap(
            byteArrayOf(
                (querySize ushr 8).toByte(), querySize.toByte(),
                (upstreamTransactionId ushr 8).toByte(), upstreamTransactionId.toByte()
            )
        )
        val udpPayloadSizeOffset = query.udpPayloadSizeOffset
        if (udpPayloadSizeOffset == null) {
            return arrayOf(lengthAndTransactionId, querySlice(query.wire, LENGTH_PREFIX_BYTES, querySize))
        }
        val udpPayloadSize = ByteBuffer.wrap(
            byteArrayOf((query.maxUdpResponseBytes ushr 8).toByte(), query.maxUdpResponseBytes.toByte())
        )
        return arrayOf(
            lengthAndTransactionId,
            querySlice(query.wire, LENGTH_PREFIX_BYTES, udpPayloadSizeOffset),
            udpPayloadSize,
            querySlice(query.wire, udpPayloadSizeOffset + 2, querySize)
        )
    }

    private fun querySlice(queryWire: ByteArray, start: Int, end: Int): ByteBuffer =
        ByteBuffer.wrap(queryWire, start, end - start).slice().asReadOnlyBuffer()

    private fun materializeFrame(buffers: Array<ByteBuffer>): ByteArray {
        val frame = ByteArray(buffers.sumOf { it.remaining() })
        var offset = 0
        for (buffer in buffers) {
            val source = buffer.duplicate()
            val length = source.remaining()
            source.get(frame, offset, length)
            offset += length
        }
        return frame
    }

    private fun readFully(
        input: java.io.InputStream,
        socket: Socket,
        output: ByteArray,
        deadlineNanos: Long
    ): Boolean {
        var offset = 0
        while (offset < output.size) {
            val remainingMillis = remainingTimeoutMillis(deadlineNanos) ?: return false
            socket.soTimeout = remainingMillis
            val read = try {
                input.read(output, offset, output.size - offset)
            } catch (_: SocketTimeoutException) {
                return false
            }
            if (read < 0) return false
            if (read > 0) offset += read
        }
        return true
    }

    private fun remainingTimeoutMillis(deadlineNanos: Long): Int? {
        val remainingNanos = deadlineNanos - System.nanoTime()
        if (remainingNanos <= 0L) return null
        return ((remainingNanos + 999_999L) / 1_000_000L)
            .coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
    }
}
