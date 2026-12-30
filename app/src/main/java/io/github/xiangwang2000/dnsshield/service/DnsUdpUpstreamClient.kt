package io.github.xiangwang2000.dnsshield.service

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.ContinuationInterceptor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull

internal data class DnsUdpUpstreamEndpoint(
    val address: InetAddress,
    val port: Int = 53
)

internal object DnsUdpUpstreamClient {
    private const val DEFAULT_ATTEMPT_TIMEOUT_MILLIS = 3_000L
    // Some Android poll calls outlive socket.close(). Bound the wait for a cancelled
    // receive without shortening the logical attempt or resending its datagram.
    private const val MAX_RECEIVE_WAIT_MILLIS = 1_000
    private const val DNS_MESSAGE_BUFFER_BYTES = DnsMessageValidator.MAX_UDP_RESPONSE_BYTES + 1

    suspend fun query(
        socket: DatagramSocket,
        query: ParsedDnsQuery,
        server: InetAddress,
        port: Int = 53,
        deadline: DnsRequestDeadline,
        attemptTimeoutMillis: Long = DEFAULT_ATTEMPT_TIMEOUT_MILLIS,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
        onAttempt: () -> Unit = {},
        receiveBufferAllocator: (Int) -> ByteArray = { ByteArray(it) },
        onTimeout: () -> Unit = {},
        onAnswer: (responseCode: Int) -> Unit = {},
        transactionIdSource: () -> Int = DnsMessageValidator::nextPlaintextTransactionId,
        requireSig0Response: Boolean = false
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
            continuation.invokeOnCancellation { socket.close() }
            val exchange = Runnable {
                if (!continuation.isActive) return@Runnable
                val result = runCatching {
                    queryUntilDeadline(
                        socket,
                        query,
                        server,
                        port,
                        attemptDeadlineNanos,
                        onAttempt,
                        receiveBufferAllocator,
                        onTimeout,
                        onAnswer,
                        transactionIdSource,
                        requireSig0Response
                    )
                }
                if (continuation.isActive) continuation.resumeWith(result)
            }
            // The tunnel dispatches onto IO before calling us. Like withContext(IO), this
            // assumes callers never enter an IO context undispatched from a non-IO thread.
            if (ioDispatcher === Dispatchers.IO && continuation.context[ContinuationInterceptor] === ioDispatcher) {
                exchange.run()
            } else {
                ioDispatcher.dispatch(continuation.context, exchange)
            }
        }
    }

    suspend fun queryWithFallback(
        socket: DatagramSocket,
        query: ParsedDnsQuery,
        upstreams: List<DnsUdpUpstreamEndpoint>,
        deadline: DnsRequestDeadline,
        onAttempt: () -> Unit = {},
        onRetry: () -> Unit = {},
        tcpQuery: suspend (DnsUdpUpstreamEndpoint) -> ByteArray? = { null },
        receiveBufferAllocator: (Int) -> ByteArray = { ByteArray(it) },
        primaryBackoff: UdpPrimaryBackoff? = null,
        onTimeout: (isPrimary: Boolean) -> Unit = {},
        onAnswer: (isPrimary: Boolean) -> Unit = {},
        onPrimaryDeferred: () -> Unit = {},
        transactionIdSource: () -> Int = DnsMessageValidator::nextPlaintextTransactionId
    ): DnsResolutionOutcome? {
        var lastFailure: Exception? = null
        var lastTruncatedResponse: ByteArray? = null
        var preferredBackupError: DnsResolutionOutcome? = null
        var receiveBuffer: ByteArray? = null
        val primary = upstreams.firstOrNull()
        val secondary = upstreams.getOrNull(1)
        val permit = if (primary != null && secondary != null) {
            primaryBackoff?.beginQuery(primary, secondary)
        } else {
            null
        }
        val preferBackup = permit?.preferBackup == true
        var primaryAttempted = false
        var primaryTimedOut = false
        var primaryResponded = false
        var primarySucceeded = false
        var backupSucceeded = false
        var cancelled = false
        var udpSendCount = 0
        val queryReceiveBufferAllocator: (Int) -> ByteArray = { size ->
            receiveBuffer ?: receiveBufferAllocator(size).also { receiveBuffer = it }
        }
        try {
            for (attemptNumber in upstreams.indices) {
                val index = if (preferBackup && attemptNumber < 2) 1 - attemptNumber else attemptNumber
                val upstream = upstreams[index]
                val isPrimary = index == 0
                val remainingMillis = deadline.remainingMillis()
                if (remainingMillis <= 0L) return preferredBackupError

                val remainingAttempts = upstreams.size - attemptNumber
                val attemptBudgetMillis = minOf(
                    DEFAULT_ATTEMPT_TIMEOUT_MILLIS,
                    if (remainingAttempts == 1) remainingMillis else maxOf(1L, remainingMillis / remainingAttempts)
                )
                var udpResponseCode = -1
                try {
                    val response = query(
                        socket = socket,
                        query = query,
                        server = upstream.address,
                        port = upstream.port,
                        deadline = deadline,
                        attemptTimeoutMillis = attemptBudgetMillis,
                        onAttempt = {
                            onAttempt()
                            if (isPrimary) primaryAttempted = true
                            if (udpSendCount++ > 0) onRetry()
                            if (preferBackup && attemptNumber == 0 && !isPrimary) onPrimaryDeferred()
                        },
                        receiveBufferAllocator = queryReceiveBufferAllocator,
                        onTimeout = {
                            onTimeout(isPrimary)
                            if (isPrimary) primaryTimedOut = true
                        },
                        onAnswer = { responseCode ->
                            udpResponseCode = responseCode
                            onAnswer(isPrimary)
                        },
                        transactionIdSource = transactionIdSource
                    )
                    if (response != null) {
                        if (DnsMessageValidator.isTruncatedResponse(response, query)) {
                            if (permit?.enabled == true && isPrimary) primaryResponded = true
                            if (DnsMessageValidator.isValidResponse(response, query)) {
                                lastTruncatedResponse = response
                            }
                            val tcpBudgetMillis = deadline.remainingMillis() / remainingAttempts
                            if (tcpBudgetMillis > 0L) {
                                // A stalled TCP retry must leave time for the next resolver after DoH fallback.
                                val tcpResponse = if (remainingAttempts == 1) {
                                    tcpQuery(upstream)
                                } else {
                                    withTimeoutOrNull(tcpBudgetMillis) { tcpQuery(upstream) }
                                }
                                if (tcpResponse != null) {
                                    val tcpResponseCode = DnsMessageValidator.validatedResponseCode(tcpResponse, query)
                                    if (tcpResponseCode >= 0) {
                                        val tcpTruncated = tcpResponse[2].toInt() and 0x02 != 0
                                        val successfulTcpOutcome = !tcpTruncated &&
                                            isSuccessfulDnsResponseCode(tcpResponseCode)
                                        if (permit?.enabled == true && !tcpTruncated &&
                                            isSuccessfulDnsResponseCode(tcpResponseCode)
                                        ) {
                                            if (isPrimary) primarySucceeded = true else backupSucceeded = true
                                        }
                                        val outcome = DnsResolutionOutcome(tcpResponse, DnsTransport.PLAINTEXT_TCP)
                                        if (preferBackup && attemptNumber == 0 && !isPrimary) {
                                            if (tcpTruncated) continue
                                            if (!successfulTcpOutcome) {
                                                preferredBackupError = outcome
                                                continue
                                            }
                                        }
                                        if (preferredBackupError != null && !successfulTcpOutcome) {
                                            return preferredBackupError
                                        }
                                        return outcome
                                    }
                                }
                            }
                        } else {
                            if (permit?.enabled == true) {
                                if (isPrimary) {
                                    primaryResponded = true
                                    if (isSuccessfulDnsResponseCode(udpResponseCode)) primarySucceeded = true
                                } else if (isSuccessfulDnsResponseCode(udpResponseCode)) {
                                    backupSucceeded = true
                                }
                            }
                            val outcome = DnsResolutionOutcome(response, DnsTransport.PLAINTEXT_UDP)
                            if (preferBackup && attemptNumber == 0 && !isPrimary &&
                                !isSuccessfulDnsResponseCode(udpResponseCode)
                            ) {
                                preferredBackupError = outcome
                            } else if (preferredBackupError != null &&
                                !isSuccessfulDnsResponseCode(udpResponseCode)
                            ) {
                                return preferredBackupError
                            } else {
                                return outcome
                            }
                        }
                    }
                } catch (exception: Exception) {
                    if (exception is CancellationException || exception is DnsSig0RetryRequired) {
                        cancelled = true
                        throw exception
                    }
                    lastFailure = exception
                }
            }
        } finally {
            if (permit != null && primaryBackoff != null) {
                if (cancelled) {
                    primaryBackoff.abandonQuery(permit)
                } else {
                    primaryBackoff.finishQuery(
                        permit = permit,
                        primaryAttempted = primaryAttempted,
                        primaryTimedOut = primaryTimedOut,
                        primaryResponded = primaryResponded,
                        primarySucceeded = primarySucceeded,
                        backupSucceeded = backupSucceeded
                    )
                }
            }
        }
        preferredBackupError?.let { return it }
        lastTruncatedResponse?.let { return DnsResolutionOutcome(it, DnsTransport.PLAINTEXT_UDP) }
        lastFailure?.let { throw it }
        return null
    }

    /** Used directly by socket-level tests. */
    fun queryBlocking(
        socket: DatagramSocket,
        query: ParsedDnsQuery,
        server: InetAddress,
        port: Int = 53,
        timeoutMillis: Int = DEFAULT_ATTEMPT_TIMEOUT_MILLIS.toInt(),
        transactionIdSource: () -> Int = DnsMessageValidator::nextPlaintextTransactionId
    ): ByteArray? {
        if (timeoutMillis <= 0) return null
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis.toLong())
        return queryUntilDeadline(socket, query, server, port, deadlineNanos, transactionIdSource = transactionIdSource)
    }

    private fun queryUntilDeadline(
        socket: DatagramSocket,
        query: ParsedDnsQuery,
        server: InetAddress,
        port: Int,
        deadlineNanos: Long,
        onAttempt: () -> Unit = {},
        receiveBufferAllocator: (Int) -> ByteArray = { ByteArray(it) },
        onTimeout: () -> Unit = {},
        onAnswer: (responseCode: Int) -> Unit = {},
        transactionIdSource: () -> Int,
        requireSig0Response: Boolean = false
    ): ByteArray? {
        if (query.wire.size > DnsMessageValidator.MAX_UDP_QUERY_BYTES ||
            deadlineNanos - System.nanoTime() <= 0L
        ) return null

        if (!socket.isConnected || socket.inetAddress != server || socket.port != port) {
            socket.disconnect()
            socket.connect(server, port)
        }
        val upstreamQuery = if (requireSig0Response) query.wire else DnsMessageValidator.prepareUpstreamQuery(query)
        val upstreamTransactionId = if (requireSig0Response) {
            query.transactionId
        } else {
            DnsMessageValidator.assignPlaintextTransactionId(upstreamQuery, query, transactionIdSource)
        }
        socket.send(DatagramPacket(upstreamQuery, upstreamQuery.size, server, port))
        onAttempt()

        val buffer = receiveBufferAllocator(DNS_MESSAGE_BUFFER_BYTES).also {
            check(it.size == DNS_MESSAGE_BUFFER_BYTES)
        }
        while (true) {
            val remainingNanos = deadlineNanos - System.nanoTime()
            if (remainingNanos <= 0L) break
            val remainingMillis = ((remainingNanos + 999_999L) / 1_000_000L)
                .coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
            socket.soTimeout = minOf(remainingMillis, MAX_RECEIVE_WAIT_MILLIS)

            val responsePacket = DatagramPacket(buffer, buffer.size)
            try {
                socket.receive(responsePacket)
            } catch (_: SocketTimeoutException) {
                if (remainingMillis > MAX_RECEIVE_WAIT_MILLIS && !socket.isClosed) continue
                break
            }

            val response = responsePacket.data.copyOfRange(
                responsePacket.offset,
                responsePacket.offset + responsePacket.length
            )
            val truncated = DnsMessageValidator.isTruncatedResponse(response, query, upstreamTransactionId)
            if (!truncated && (responsePacket.length >= buffer.size || response.size > query.maxUdpResponseBytes)) {
                continue
            }
            val validation = DnsMessageValidator.validateResponse(response, query, upstreamTransactionId)
            if (!validation.isValid) {
                // A partial UDP TC reply is only a signal to fetch the complete answer via TCP.
                if (truncated && !requireSig0Response) {
                    return DnsMessageValidator.restoreClientTransactionId(response, query)
                }
                continue
            }
            val accepted = finishPlaintextDnsResponse(
                response, query, { upstreamQuery.contentEquals(query.wire) }, validation.hasSig0, requireSig0Response
            ) {
                DnsSig0RetryRequired(DnsUdpUpstreamEndpoint(server, port), DnsTransport.PLAINTEXT_UDP, deadlineNanos)
            }
            if (accepted != null) {
                if (!truncated) onAnswer(validation.responseCode)
                return accepted
            }
        }
        // Teardown can race either a receive timeout or the deadline check after a rejected reply.
        if (!socket.isClosed) onTimeout()
        return null
    }

    private fun isSuccessfulDnsResponseCode(responseCode: Int): Boolean = responseCode == 0 || responseCode == 3
}
