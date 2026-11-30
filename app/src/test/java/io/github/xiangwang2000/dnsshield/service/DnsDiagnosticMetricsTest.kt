package io.github.xiangwang2000.dnsshield.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsDiagnosticMetricsTest {
    @Test
    fun terminalResultsConserveReceivedQueriesAndClassificationsStaySeparate() {
        val metrics = DnsDiagnosticMetrics()
        val cacheHit = metrics.begin(0L)
        val coalesced = metrics.begin(0L)
        val overloaded = metrics.begin(0L)
        val blocked = metrics.begin(0L)
        val rejected = metrics.begin(0L)

        metrics.recordCacheHit(cacheHit)
        metrics.recordCoalesced(coalesced)
        metrics.recordOverload(overloaded)
        metrics.recordTransportAttempt(overloaded, DnsUpstreamTransport.DOH_CALL_QUEUED)
        metrics.recordTransportAttempt(overloaded, DnsUpstreamTransport.UDP)
        metrics.recordUdpRetryAttempt(overloaded)
        metrics.recordFallbackAttempt(overloaded)
        assertTrue(metrics.complete(cacheHit, DnsClientTerminalOutcome.RESOLVED, completedAtNanos = 1_000_000L))
        assertTrue(metrics.complete(coalesced, DnsClientTerminalOutcome.RESOLVED, completedAtNanos = 2_000_000L))
        assertTrue(metrics.complete(overloaded, DnsClientTerminalOutcome.FAILED, completedAtNanos = 3_000_000L))
        assertTrue(metrics.complete(blocked, DnsClientTerminalOutcome.BLOCKED, completedAtNanos = 4_000_000L))
        assertTrue(metrics.complete(rejected, DnsClientTerminalOutcome.REJECTED, completedAtNanos = 5_000_000L))

        assertFalse(metrics.complete(overloaded, DnsClientTerminalOutcome.RESOLVED, completedAtNanos = 6_000_000L))
        metrics.recordOverload(overloaded)
        val snapshot = metrics.snapshot()

        assertEquals(5L, snapshot.received)
        assertEquals(2L, snapshot.resolved)
        assertEquals(1L, snapshot.blocked)
        assertEquals(1L, snapshot.failed)
        assertEquals(1L, snapshot.rejected)
        assertEquals(snapshot.received, snapshot.terminalCount + snapshot.pending)
        assertEquals(1L, snapshot.cacheHits)
        assertEquals(1L, snapshot.coalesced)
        assertEquals(1L, snapshot.overloaded)
        assertEquals(1L, snapshot.dohCallsQueued)
        assertEquals(1L, snapshot.udpAttempts)
        assertEquals(1L, snapshot.udpRetryAttempts)
        assertEquals(0L, snapshot.tcpAttempts)
        assertEquals(1L, snapshot.fallbackAttempts)
        assertEquals(0L, snapshot.pending)
        assertEquals(5, snapshot.latency.sampleCount)
    }

    @Test
    fun pendingDepthTracksOutstandingRequestsAndResetIgnoresOldCompletions() {
        val metrics = DnsDiagnosticMetrics()
        val outstanding = metrics.begin(0L)
        metrics.begin(0L)
        assertEquals(2L, metrics.snapshot().pending)
        assertEquals(2L, metrics.snapshot().peakPending)
        assertEquals(metrics.snapshot().received, metrics.snapshot().terminalCount + metrics.snapshot().pending)

        metrics.reset()
        assertFalse(metrics.complete(outstanding, DnsClientTerminalOutcome.FAILED, completedAtNanos = 10L))
        assertEquals(DnsDiagnosticsSnapshot(), metrics.snapshot())
    }

    @Test
    fun udpDiagnosticsCountByResolverAndResetWithTheSession() {
        val metrics = DnsDiagnosticMetrics()
        val primary = metrics.begin(0L)
        val secondary = metrics.begin(0L)
        val deferred = metrics.begin(0L)

        metrics.recordUdpTimeout(primary, isPrimary = true)
        metrics.recordUdpTimeout(secondary, isPrimary = false)
        metrics.recordUdpAnswer(primary, isPrimary = true)
        metrics.recordUdpAnswer(secondary, isPrimary = false)
        metrics.recordUdpPrimaryDeferred(deferred)

        val snapshot = metrics.snapshot()
        assertEquals(1L, snapshot.primaryUdpTimeouts)
        assertEquals(1L, snapshot.secondaryUdpTimeouts)
        assertEquals(1L, snapshot.primaryUdpAnswers)
        assertEquals(1L, snapshot.secondaryUdpAnswers)
        assertEquals(1L, snapshot.primaryUdpDeferredToBackup)

        metrics.reset()
        metrics.recordUdpTimeout(primary, isPrimary = true)
        assertEquals(DnsDiagnosticsSnapshot(), metrics.snapshot())
    }

    @Test
    fun upstreamDnssecObservationKeepsItsTransportAndIgnoresCacheAndStaleRequests() {
        val metrics = DnsDiagnosticMetrics()
        val dohRequest = metrics.begin(0L)
        val encrypted = checkNotNull(DnsTransport.ENCRYPTED_HTTPS.diagnosticStatus())
        assertEquals(DnsTransportStatus.ENCRYPTED_HTTPS, encrypted)
        assertTrue(metrics.recordUpstreamDnssec(dohRequest, encrypted, authenticatedData = true))
        assertTrue(metrics.complete(dohRequest, DnsClientTerminalOutcome.RESOLVED, completedAtNanos = 1L))

        val firstObservation = metrics.snapshot().upstreamDnssec
        val repeatedDohRequest = metrics.begin(2L)
        assertFalse(metrics.recordUpstreamDnssec(repeatedDohRequest, encrypted, authenticatedData = true))
        assertSame(firstObservation, metrics.snapshot().upstreamDnssec)
        assertTrue(metrics.complete(repeatedDohRequest, DnsClientTerminalOutcome.RESOLVED, completedAtNanos = 3L))

        val systemRequest = metrics.begin(4L)
        val system = checkNotNull(DnsTransport.SYSTEM.diagnosticStatus())
        assertEquals(DnsTransportStatus.SYSTEM, system)
        assertTrue(metrics.recordUpstreamDnssec(systemRequest, system, authenticatedData = false))
        assertTrue(metrics.complete(systemRequest, DnsClientTerminalOutcome.RESOLVED, completedAtNanos = 5L))
        assertEquals(DnsUpstreamDnssecObservation(DnsTransportStatus.SYSTEM, false), metrics.snapshot().upstreamDnssec)

        val staleRequest = metrics.begin(6L)
        metrics.reset()
        assertFalse(metrics.recordUpstreamDnssec(staleRequest, DnsTransportStatus.PLAINTEXT_UDP, true))
        assertNull(metrics.snapshot().upstreamDnssec)
    }

    @Test
    fun diagnosticDnssecTransportMapsResolverPathsAndOmitsUnavailableTransport() {
        assertEquals(DnsTransportStatus.ENCRYPTED_HTTPS, DnsTransport.ENCRYPTED_HTTPS.diagnosticStatus())
        assertEquals(DnsTransportStatus.PLAINTEXT_UDP, DnsTransport.PLAINTEXT_UDP.diagnosticStatus())
        assertEquals(DnsTransportStatus.PLAINTEXT_TCP, DnsTransport.PLAINTEXT_TCP.diagnosticStatus())
        assertEquals(DnsTransportStatus.SYSTEM, DnsTransport.SYSTEM.diagnosticStatus())
        assertNull(DnsTransport.UNAVAILABLE.diagnosticStatus())
    }

    @Test
    fun latencyStorageAndPercentilesStayWithinFixedWindow() {
        val metrics = DnsDiagnosticMetrics()
        val sampleCount = DnsDiagnosticMetrics.LATENCY_WINDOW_SIZE + 10

        repeat(sampleCount) { index ->
            val request = metrics.begin(0L)
            metrics.complete(
                request,
                DnsClientTerminalOutcome.RESOLVED,
                completedAtNanos = (index + 1L) * 1_000_000L
            )
        }

        val latency = metrics.snapshot().latency
        assertEquals(DnsDiagnosticMetrics.LATENCY_WINDOW_SIZE, latency.sampleCount)
        assertEquals(74L, latency.p50Millis)
        assertEquals(132L, latency.p95Millis)
        assertNull(DnsDiagnosticMetrics().snapshot().latency.p50Millis)
    }

    @Test
    fun coalescedWaitSummaryIsBoundedAndResettable() {
        val metrics = DnsDiagnosticMetrics(latencyWindowSize = 4)

        repeat(6) { index ->
            val request = metrics.begin(0L)
            metrics.recordCoalescedWait(request, (index + 1L) * 1_000_000L)
            metrics.complete(request, DnsClientTerminalOutcome.RESOLVED, completedAtNanos = 1L)
        }

        val wait = metrics.snapshot().coalescedWait
        assertEquals(4, wait.sampleCount)
        assertEquals(4L, wait.p50Millis)
        assertEquals(6L, wait.p95Millis)
        assertEquals(6L, wait.p99Millis)

        metrics.reset()
        assertEquals(DnsCoalescedWaitSummary(), metrics.snapshot().coalescedWait)
    }
}
