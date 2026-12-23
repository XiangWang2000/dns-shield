package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import android.os.SystemClock
import android.util.LruCache
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyCacheKey
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyDecision
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.data.DnsResolverMode
import io.github.xiangwang2000.dnsshield.logError
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Semaphore

internal const val MAX_CONCURRENT_DNS_QUERIES = 24
private const val MAX_COALESCED_DNS_QUERY_WAITERS = 8

internal fun normalizedPolicyDomain(domain: String): String? =
    domain.lowercase().trim().takeUnless { it.isEmpty() || it == "unknown" }

/** Service-owned query admission, local policy, resolution and response delivery. */
internal class VpnDnsQueryProcessor(
    context: Context,
    private val upstreamResolver: DnsUpstreamResolver,
    private val dnsStateLock: Any,
    private val snapshotDnsState: () -> DnsStateSnapshot,
    private val isCurrentDnsStateLocked: (DnsStateSnapshot) -> Boolean,
    private val awaitSystemRoute: suspend (DnsStateSnapshot, DnsRequestDeadline) -> Boolean,
    private val awaitStableUnderlyingNetwork: suspend (DnsStateSnapshot, DnsRequestDeadline) -> Boolean,
    private val networkRecoveryTracker: UnderlyingNetworkRecoveryTracker
) {
    private val answerCache = DnsAnswerCache()
    private val blockDecisionCache = LruCache<DomainPolicyCacheKey, DomainPolicyDecision>(1024)
    private val systemDnsRouteWaiters = Semaphore(
        MAX_CONCURRENT_DNS_QUERIES * (1 + MAX_COALESCED_DNS_QUERY_WAITERS)
    )
    private val queryAdmission = BoundedDnsQueryAdmission<DnsQueryKey>(
        maxUniqueKeys = MAX_CONCURRENT_DNS_QUERIES,
        maxWaitersPerKey = MAX_COALESCED_DNS_QUERY_WAITERS
    )
    private val activeDnsLeaders = ConcurrentHashMap<Job, DnsStateSnapshot>()
    private val queryLogger = VpnDnsQueryLogger(context)

    fun clearAnswers() = answerCache.clear()

    fun clearCaches() {
        clearAnswers()
        blockDecisionCache.evictAll()
    }

    fun cancelPreviousNetwork(currentGeneration: Long) {
        activeDnsLeaders.forEach { (job, state) ->
            if (state.underlyingNetworkGeneration != currentGeneration) {
                job.cancel(CancellationException("Underlying network changed"))
            }
        }
    }

    private fun isCurrentDnsState(state: DnsStateSnapshot): Boolean = synchronized(dnsStateLock) {
        isCurrentDnsStateLocked(state)
    }

    private fun policyDecision(domain: String, dnsState: DnsStateSnapshot): DomainPolicyDecision {
        val normalized = normalizedPolicyDomain(domain) ?: return DomainPolicyDecision.DEFAULT_ALLOW
        val cacheKey = DomainPolicyCacheKey(normalized, dnsState.policyAssembly)
        blockDecisionCache.get(cacheKey)?.let { return it }

        // Match outside the lock, then publish only if the captured session is still current.
        val decision = dnsState.policyAssembly.matcher.decisionFor(normalized)
        synchronized(dnsStateLock) {
            if (isCurrentDnsStateLocked(dnsState)) blockDecisionCache.put(cacheKey, decision)
        }
        return decision
    }

    fun handleDnsQuery(
        tunnelScope: CoroutineScope?,
        dnsPacket: DnsClientQuery,
        receivedAtNanos: Long,
        responseWriter: DnsResponseWriter,
        request: DnsDiagnosticMetrics.Request = DnsLogRuntime.beginDnsRequest(receivedAtNanos),
        resumedFrom: DnsStateSnapshot? = null
    ) {
        val dnsState = snapshotDnsState()
        if (resumedFrom != null &&
            (dnsState.sessionGeneration != resumedFrom.sessionGeneration ||
                dnsState.resolverGeneration != resumedFrom.resolverGeneration ||
                dnsState.policyAssembly !== resumedFrom.policyAssembly)
        ) {
            failDnsQuery(dnsPacket, responseWriter, request)
            return
        }
        val queryKey = DnsQueryKey(
            bytes = dnsPacket.payload,
            resolverGeneration = dnsState.resolverGeneration,
            underlyingNetworkGeneration = dnsState.underlyingNetworkGeneration,
            policyAssembly = dnsState.policyAssembly
        )
        val decision = resolveLocallyOrGetUpstreamDecision(dnsPacket, dnsState, queryKey, request, responseWriter) ?: return

        val activeScope = tunnelScope
        if (activeScope == null || !activeScope.isActive) {
            failDnsQuery(dnsPacket, responseWriter, request)
            return
        }

        if (resumedFrom == null && dnsState.server.resolverMode == DnsResolverMode.SYSTEM &&
            dnsState.systemDnsNetwork == null
        ) {
            // Always-on can bring up the tunnel before Android selects an underlay.
            // These queries have not been sent, so they can use the next route and
            // must take a new snapshot without extending their original deadline.
            if (!systemDnsRouteWaiters.tryAcquire()) {
                rejectDnsOverload(dnsPacket, responseWriter, request)
                return
            }
            val deadline = DnsRequestDeadline.fromReceivedAt(receivedAtNanos)
            activeScope.launch {
                val ready = awaitSystemRoute(dnsState, deadline)
                if (ready) {
                    handleDnsQuery(activeScope, dnsPacket, receivedAtNanos, responseWriter, request, resumedFrom = dnsState)
                } else {
                    failDnsQuery(dnsPacket, responseWriter, request)
                }
            }.invokeOnCompletion { completion ->
                systemDnsRouteWaiters.release()
                if (completion != null) DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            }
            return
        }

        if (!isCurrentDnsState(dnsState)) {
            failDnsQuery(dnsPacket, responseWriter, request)
            return
        }
        if (decision == DomainPolicyDecision.USER_ALLOW) {
            DnsLogRuntime.recordDomainDecision(
                requireNotNull(dnsPacket.query.question.domainName), DnsDecisionReason.USER_RULE, DnsDecision.ALLOW
            )
        }

        val lease = when (val admission = queryAdmission.tryAdmit(queryKey)) {
            is DnsQueryAdmission.Leader -> admission.lease
            is DnsQueryAdmission.Waiter -> {
                DnsLogRuntime.recordCoalesced(request)
                admission.lease
            }
            DnsQueryAdmission.Rejected -> {
                rejectDnsOverload(dnsPacket, responseWriter, request)
                return
            }
        }
        val deadline = DnsRequestDeadline.fromReceivedAt(receivedAtNanos)
        val networkCancellationResponseSent = AtomicBoolean(false)
        val requestJob = activeScope.launch(start = CoroutineStart.LAZY) {
            try {
                val outcome = forwardAdmittedDnsQuery(
                    dnsPacket = dnsPacket,
                    dnsState = dnsState,
                    queryKey = queryKey,
                    deadline = deadline,
                    lease = lease,
                    request = request,
                    responseWriter = responseWriter
                )
                DnsLogRuntime.completeDnsRequest(request, outcome)
            } catch (exception: CancellationException) {
                DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
                if (DnsVpnService.lifecycleStateFlow.value.isRunning && activeScope.isActive && !isCurrentDnsState(dnsState)) {
                    if (lease.isLeader) queryAdmission.completeLeader(lease, null)
                    if (networkCancellationResponseSent.compareAndSet(false, true)) {
                        sendServFailResponse(dnsPacket, responseWriter)
                    }
                } else {
                    throw exception
                }
            } catch (exception: Exception) {
                logError(DnsVpnService.TAG, "Failed in DNS query coroutine", exception)
                if (lease.isLeader) queryAdmission.completeLeader(lease, null)
                sendServFailResponse(dnsPacket, responseWriter)
                DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            }
        }
        if (lease.isLeader) activeDnsLeaders[requestJob] = dnsState
        requestJob.invokeOnCompletion { completion ->
            DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            activeDnsLeaders.remove(requestJob)
            if (lease.isLeader) queryAdmission.completeLeader(lease, null)
            queryAdmission.release(lease)
            if (
                completion is CancellationException &&
                lease.isLeader &&
                DnsVpnService.lifecycleStateFlow.value.isRunning &&
                activeScope.isActive &&
                !isCurrentDnsState(dnsState) &&
                networkCancellationResponseSent.compareAndSet(false, true)
            ) {
                sendServFailResponse(dnsPacket, responseWriter)
            }
        }
        requestJob.start()
    }

    private fun failDnsQuery(
        packet: DnsClientQuery,
        responseWriter: DnsResponseWriter,
        request: DnsDiagnosticMetrics.Request
    ) {
        sendServFailResponse(packet, responseWriter)
        DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
    }

    private fun rejectDnsOverload(
        packet: DnsClientQuery,
        responseWriter: DnsResponseWriter,
        request: DnsDiagnosticMetrics.Request
    ) {
        DnsLogRuntime.recordOverload(request)
        failDnsQuery(packet, responseWriter, request)
        queryLogger.overloaded(packet.payload)
    }

    /** Null means this query was already answered locally, including errors. */
    private fun resolveLocallyOrGetUpstreamDecision(
        dnsPacket: DnsClientQuery,
        dnsState: DnsStateSnapshot,
        queryKey: DnsQueryKey,
        request: DnsDiagnosticMetrics.Request,
        responseWriter: DnsResponseWriter
    ): DomainPolicyDecision? {
        val domain = dnsPacket.query.question.domainName ?: "Unknown"
        val cachedResponse = try {
            answerCache.lookup(queryKey, dnsPacket.query.transactionId)
        } catch (exception: Exception) {
            logError(DnsVpnService.TAG, "Failed to read DNS cache", exception)
            sendServFailResponse(dnsPacket, responseWriter)
            DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            return null
        }
        if (cachedResponse != null) {
            if (!sendResolvedResponseIfCurrent(dnsPacket, dnsState, cachedResponse, responseWriter)) {
                sendServFailResponse(dnsPacket, responseWriter)
                DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
                return null
            }
            DnsLogRuntime.recordCacheHit(request)
            DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.RESOLVED)
            // Answer hits bypass the block decision cache. Check only the captured user rules.
            if (dnsPacket.query.question.domainName != null && domain != "unknown" &&
                dnsState.policyAssembly.userRuleMatcher.decisionFor(domain) == DomainRuleAction.ALLOW
            ) {
                DnsLogRuntime.recordDomainDecision(domain, DnsDecisionReason.USER_RULE, DnsDecision.ALLOW)
            }
            queryLogger.cached(dnsPacket.payload, domain, cachedResponse.size)
            return null
        }

        val decision = try {
            policyDecision(domain, dnsState)
        } catch (exception: Exception) {
            logError(DnsVpnService.TAG, "Failed to evaluate DNS block policy", exception)
            sendServFailResponse(dnsPacket, responseWriter)
            DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            return null
        }
        if (!decision.blocked) return decision

        val blockedResponse = DnsMessageValidator.buildNxDomainResponse(dnsPacket.query)
        if (!sendResolvedResponseIfCurrent(dnsPacket, dnsState, blockedResponse, responseWriter)) {
            sendServFailResponse(dnsPacket, responseWriter)
            DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.FAILED)
            return null
        }
        DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.BLOCKED)
        val reason = if (decision == DomainPolicyDecision.USER_BLOCK) {
            DnsDecisionReason.USER_RULE
        } else {
            DnsDecisionReason.PROTECTION_LIST
        }
        DnsLogRuntime.recordDomainDecision(domain, reason)
        queryLogger.blocked(domain)
        return null
    }

    private fun sendResolvedResponseIfCurrent(
        dnsPacket: DnsClientQuery,
        dnsState: DnsStateSnapshot,
        response: ByteArray,
        responseWriter: DnsResponseWriter
    ): Boolean {
        val responseId = readUnsignedShort(response, 0)
        if (responseId != dnsPacket.query.transactionId &&
            DnsMessageValidator.hasSig0Response(response, dnsPacket.query, expectedTransactionId = responseId)
        ) return false

        return DnsResolvedResponseCommitter.sendIfCurrent(
            stateLock = dnsStateLock,
            isCurrent = { isCurrentDnsStateLocked(dnsState) },
            response = response,
            transactionIdSource = dnsPacket.payload,
            responseWriter = responseWriter
        )
    }

    private fun sendServFailResponse(
        dnsPacket: DnsClientQuery,
        responseWriter: DnsResponseWriter
    ) {
        networkRecoveryTracker.recordFailure()
        responseWriter.send(DnsMessageValidator.buildServFailResponse(dnsPacket.query))
    }

    private fun putCacheIfCurrentState(
        dnsState: DnsStateSnapshot,
        queryKey: DnsQueryKey,
        response: ValidatedDnsResponse
    ): Boolean {
        // Build a private copy outside the state lock. Only publish in the captured generation.
        val entry = DnsResponseCacheEntry.create(response) { SystemClock.elapsedRealtime() }
        return synchronized(dnsStateLock) {
            if (!isCurrentDnsStateLocked(dnsState)) return@synchronized false
            if (entry != null) {
                answerCache.store(queryKey, entry)
            }
            true
        }
    }

    private suspend fun forwardAdmittedDnsQuery(
        dnsPacket: DnsClientQuery,
        dnsState: DnsStateSnapshot,
        queryKey: DnsQueryKey,
        deadline: DnsRequestDeadline,
        lease: BoundedDnsQueryAdmission.Lease<DnsQueryKey>,
        request: DnsDiagnosticMetrics.Request,
        responseWriter: DnsResponseWriter
    ): DnsClientTerminalOutcome {
        val dnsPayload = dnsPacket.payload
        val query = dnsPacket.query
        val domain = query.question.domainName ?: "Unknown"
        if (!isCurrentDnsState(dnsState)) {
            if (lease.isLeader) queryAdmission.completeLeader(lease, null)
            sendServFailResponse(dnsPacket, responseWriter)
            return DnsClientTerminalOutcome.FAILED
        }
        if (lease.isLeader && !awaitStableUnderlyingNetwork(dnsState, deadline)) {
            queryAdmission.completeLeader(lease, null)
            sendServFailResponse(dnsPacket, responseWriter)
            return DnsClientTerminalOutcome.FAILED
        }
        val sharedResponse = if (lease.isLeader) {
            try {
                val remainingMillis = deadline.remainingMillis()
                if (remainingMillis <= 0L) {
                    null
                } else {
                    withTimeoutOrNull(remainingMillis) {
                        val upstreamOutcome = resolveUpstreamQuery(dnsPayload, query, domain, dnsState, deadline, request)
                        val response = upstreamOutcome?.response ?: return@withTimeoutOrNull null
                        val validated = upstreamOutcome.validatedResponse?.takeIf { it.wire === response }
                            ?: DnsMessageValidator.validateResponseForCache(response, query)
                            ?: return@withTimeoutOrNull null
                        if (!putCacheIfCurrentState(dnsState, queryKey, validated)) return@withTimeoutOrNull null
                        val acceptedResponse = validated.wire.takeIf {
                            deadline.remainingMillis() > 0L && isCurrentDnsState(dnsState)
                        }
                        if (acceptedResponse != null) {
                            val transport = upstreamOutcome.transport.diagnosticStatus()
                            if (transport != null) {
                                val authenticatedData = (acceptedResponse[3].toInt() and 0x20) != 0
                                DnsLogRuntime.recordUpstreamDnssec(request, transport, authenticatedData)
                            }
                        }
                        acceptedResponse
                    }
                }
            } catch (exception: CancellationException) {
                throw exception
            } catch (exception: Exception) {
                logError(DnsVpnService.TAG, "DNS resolution leader failed", exception)
                null
            }.also { queryAdmission.completeLeader(lease, it) }
        } else {
            val queueWaitStartedNanos = System.nanoTime()
            try {
                val remainingMillis = deadline.remainingMillis()
                if (remainingMillis <= 0L) null else withTimeoutOrNull(remainingMillis) { lease.result.await() }
            } finally {
                DnsLogRuntime.recordCoalescedWait(request, System.nanoTime() - queueWaitStartedNanos)
            }
        }

        if (sharedResponse != null) {
            if (!sendResolvedResponseIfCurrent(dnsPacket, dnsState, sharedResponse, responseWriter)) {
                sendServFailResponse(dnsPacket, responseWriter)
                return DnsClientTerminalOutcome.FAILED
            }
            queryLogger.answered(dnsPayload, domain, sharedResponse.size)
            return DnsClientTerminalOutcome.RESOLVED
        } else {
            sendServFailResponse(dnsPacket, responseWriter)
            queryLogger.failed(dnsPayload, domain)
            return DnsClientTerminalOutcome.FAILED
        }
    }

    private suspend fun resolveUpstreamQuery(
        dnsPayload: ByteArray,
        query: ParsedDnsQuery,
        domain: String,
        dnsState: DnsStateSnapshot,
        deadline: DnsRequestDeadline,
        request: DnsDiagnosticMetrics.Request
    ): DnsResolutionOutcome? {
        val usesSystemDns = dnsState.server.resolverMode == DnsResolverMode.SYSTEM
        val outcome = upstreamResolver.resolve(query, dnsState, deadline, request)

        if (!isCurrentDnsState(dnsState)) return null
        when (outcome.transport) {
            DnsTransport.ENCRYPTED_HTTPS -> VpnRuntimeState.transport.value = DnsTransportStatus.ENCRYPTED_HTTPS
            DnsTransport.PLAINTEXT_UDP -> VpnRuntimeState.transport.value = DnsTransportStatus.PLAINTEXT_UDP
            DnsTransport.PLAINTEXT_TCP -> VpnRuntimeState.transport.value = DnsTransportStatus.PLAINTEXT_TCP
            DnsTransport.SYSTEM -> VpnRuntimeState.transport.value = DnsTransportStatus.SYSTEM
            DnsTransport.UNAVAILABLE -> {
                VpnRuntimeState.transport.value = when {
                    usesSystemDns -> DnsTransportStatus.UNAVAILABLE_SYSTEM
                    dnsState.server.allowPlaintextFallback -> DnsTransportStatus.UNAVAILABLE_FALLBACK
                    else -> DnsTransportStatus.UNAVAILABLE_STRICT
                }
            }
        }
        queryLogger.resolution(outcome.transport, dnsState, dnsPayload, domain)
        if (outcome.response == null || deadline.remainingMillis() <= 0L || !isCurrentDnsState(dnsState)) return null
        return outcome
    }
}
