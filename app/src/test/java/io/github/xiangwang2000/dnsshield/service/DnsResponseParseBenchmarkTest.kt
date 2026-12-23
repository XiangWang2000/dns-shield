package io.github.xiangwang2000.dnsshield.service

import java.io.ByteArrayInputStream
import java.lang.management.ManagementFactory
import java.lang.management.ThreadMXBean
import java.util.Locale
import kotlin.test.Test
import kotlinx.coroutines.runBlocking

/**
 * Compares the legacy DoH body-validation path with the validated-metadata path on identical JVM
 * fixtures. Structural counts are derived from the production call sites, not parser counters.
 * Timings and allocation totals describe this host JVM component workload, not Android behavior.
 */
class DnsResponseParseBenchmarkTest {
    @Test
    fun reportsCurrentResponsePathCosts() {
        val fixtures = fixtures()
        assertPathParity(fixtures)
        val scenarios = scenarios(fixtures)
        val samples = scenarios.associateWith { mutableListOf<Sample>() }
        // Warm both paths before collecting samples. Reverse each round to balance JVM drift.
        repeat(WARMUP_ROUNDS + MEASURED_ROUNDS) { round ->
            val order = if (round % 2 == 0) scenarios else scenarios.asReversed()
            for (scenario in order) {
                val sample = measure(scenario)
                if (round >= WARMUP_ROUNDS) samples.getValue(scenario).add(sample)
            }
        }
        samples.forEach { (scenario, measurements) -> report(scenario, measurements) }
        check(benchmarkSink != 0L)
    }

    private data class Fixture(
        val name: String,
        val query: ParsedDnsQuery,
        val response: ByteArray,
        val recordCount: Int
    )

    private enum class Path(val label: String) {
        LEGACY("legacy"),
        VALIDATED_METADATA("validated_metadata")
    }

    private data class ResolvedResponse(
        val response: ByteArray,
        val cacheEntry: DnsResponseCacheEntry
    )

    private data class Scenario(
        val name: String,
        val bodyReads: Int,
        val responseValidationPasses: Int,
        val cacheMetadataPasses: Int,
        val cacheCreates: Int,
        val cacheHits: Int,
        val clientDeliveries: Int,
        val udpTruncationCalls: Int,
        val udpTruncationRecordScanPasses: Int,
        val recordCount: Int,
        val runBatch: () -> Unit
    )

    private data class Sample(
        val wallNanos: Long,
        val cpuNanos: Long?,
        val allocatedBytes: Long?
    )

    private fun fixtures(): List<Fixture> = listOf(
        positiveFixture("a", type = 1, data = byteArrayOf(192.toByte(), 0, 2, 1)),
        positiveFixture("aaaa", type = 28, data = ByteArray(16) { it.toByte() }),
        negativeSoaFixture(),
        dnssecFixture(),
        largeMultiRecordFixture()
    )

    private fun scenarios(fixtures: List<Fixture>): List<Scenario> = buildList {
        fixtures.forEach { fixture ->
            add(freshResponseScenario(fixture, Path.LEGACY))
            add(freshResponseScenario(fixture, Path.VALIDATED_METADATA))
        }
        listOf(fixtures.first(), fixtures.last()).forEach { fixture ->
            add(cacheHitScenario(fixture, Path.LEGACY))
            add(cacheHitScenario(fixture, Path.VALIDATED_METADATA))
            add(coalescedScenario(fixture, Path.LEGACY))
            add(coalescedScenario(fixture, Path.VALIDATED_METADATA))
        }
    }

    private fun freshResponseScenario(fixture: Fixture, path: Path): Scenario {
        val truncations = truncationCount(fixture, clientCount = 1)
        val deliveryTruncateCalls = truncateCallCount(fixture, path, clientCount = 1)
        val pathValidations = if (path == Path.LEGACY) 3 else 1
        return Scenario(
            name = "${path.label}_uncached_doh_${fixture.name}",
            bodyReads = 1,
            responseValidationPasses = pathValidations + deliveryTruncateCalls,
            cacheMetadataPasses = 1,
            cacheCreates = 1,
            cacheHits = 0,
            clientDeliveries = 1,
            udpTruncationCalls = deliveryTruncateCalls,
            udpTruncationRecordScanPasses = truncations,
            recordCount = fixture.recordCount
        ) {
            val resolved = resolveResponse(fixture, path)
            val clientResponse = deliverUdpPayload(resolved.response, fixture.query, path, IPV4_HEADER_BYTES)
            benchmarkSink += resolved.cacheEntry.estimatedCacheWeightBytes + clientResponse.size
        }
    }

    private fun cacheHitScenario(fixture: Fixture, path: Path): Scenario {
        val cacheEntry = resolveResponse(fixture, path).cacheEntry
        val truncations = truncationCount(fixture, clientCount = 1)
        val deliveryTruncateCalls = truncateCallCount(fixture, path, clientCount = 1)
        return Scenario(
            name = "${path.label}_cache_hit_${fixture.name}",
            bodyReads = 0,
            responseValidationPasses = deliveryTruncateCalls,
            cacheMetadataPasses = 0,
            cacheCreates = 0,
            cacheHits = 1,
            clientDeliveries = 1,
            udpTruncationCalls = deliveryTruncateCalls,
            udpTruncationRecordScanPasses = truncations,
            recordCount = fixture.recordCount
        ) {
            val response = cacheEntry.responseAtCurrentTime(fixture.query.transactionId)
                ?: error("Prepared cache entry expired")
            val clientResponse = deliverUdpPayload(response, fixture.query, path, IPV4_HEADER_BYTES)
            benchmarkSink += clientResponse.size
        }
    }

    private fun coalescedScenario(fixture: Fixture, path: Path): Scenario {
        val deliveries = WAITER_COUNT + 1
        val truncations = truncationCount(fixture, deliveries)
        val deliveryTruncateCalls = truncateCallCount(fixture, path, deliveries)
        val pathValidations = if (path == Path.LEGACY) 3 else 1
        val clientQueries = coalescedQueries(fixture)
        return Scenario(
            name = "${path.label}_coalesced_${WAITER_COUNT}_waiters_${fixture.name}",
            bodyReads = 1,
            responseValidationPasses = pathValidations + deliveryTruncateCalls,
            cacheMetadataPasses = 1,
            cacheCreates = 1,
            cacheHits = 0,
            clientDeliveries = deliveries,
            udpTruncationCalls = deliveryTruncateCalls,
            udpTruncationRecordScanPasses = truncations,
            recordCount = fixture.recordCount
        ) {
            val clientResponses = coalescedResponses(fixture, path, clientQueries)
            benchmarkSink += clientResponses.sumOf { it.size.toLong() }
        }
    }

    private fun resolveResponse(fixture: Fixture, path: Path): ResolvedResponse {
        return when (path) {
            Path.LEGACY -> {
                val response = readLegacyValidatedBody(fixture)
                    ?: error("Fixture ${fixture.name} body was rejected by the legacy path")
                if (!DnsMessageValidator.isValidResponse(response, fixture.query)) {
                    error("Fixture ${fixture.name} failed legacy service validation")
                }
                val entry = DnsResponseCacheEntry.create(response, fixture.query) { 0L }
                    ?: error("Fixture ${fixture.name} was not cacheable by the legacy path")
                ResolvedResponse(response, entry)
            }
            Path.VALIDATED_METADATA -> {
                val validated = readValidatedResponse(fixture)
                    ?: error("Fixture ${fixture.name} body was rejected by the metadata path")
                val entry = DnsResponseCacheEntry.create(validated) { 0L }
                    ?: error("Fixture ${fixture.name} was not cacheable by the metadata path")
                ResolvedResponse(validated.wire, entry)
            }
        }
    }

    private fun coalescedResponses(
        fixture: Fixture,
        path: Path,
        clientQueries: List<ParsedDnsQuery>
    ): List<ByteArray> {
        val admission = BoundedDnsQueryAdmission<Int>(
            maxUniqueKeys = 1,
            maxWaitersPerKey = WAITER_COUNT
        )
        val leader = admission.tryAdmit(1) as? DnsQueryAdmission.Leader<Int>
            ?: error("Expected one coalesced leader")
        val waiters = List(WAITER_COUNT) {
            admission.tryAdmit(1) as? DnsQueryAdmission.Waiter<Int>
                ?: error("Expected a coalesced waiter")
        }
        try {
            val resolved = resolveResponse(fixture, path)
            admission.completeLeader(leader.lease, resolved.response)
            benchmarkSink += resolved.cacheEntry.estimatedCacheWeightBytes
            val sharedResponses = listOf(resolved.response) + runBlocking {
                waiters.map { it.lease.result.await() ?: error("Coalesced response was empty") }
            }
            check(clientQueries.size == sharedResponses.size) { "Unexpected coalesced client count" }
            val deliveredResponses = ArrayList<ByteArray>(sharedResponses.size)
            val stateLock = Any()
            sharedResponses.forEachIndexed { index, sharedResponse ->
                val query = clientQueries[index]
                check(
                    DnsResolvedResponseCommitter.sendIfCurrent(
                        stateLock = stateLock,
                        isCurrent = { true },
                        response = sharedResponse,
                        transactionIdSource = query.wire,
                        responseWriter = DnsResponseWriter { response ->
                            deliveredResponses += deliverUdpPayload(response, query, path, IPV4_HEADER_BYTES)
                        }
                    )
                ) { "Coalesced response was not committed" }
            }
            return deliveredResponses
        } finally {
            waiters.forEach { admission.release(it.lease) }
            admission.release(leader.lease)
        }
    }

    private fun assertPathParity(fixtures: List<Fixture>) {
        fixtures.forEach { fixture ->
            val legacy = deliveredFreshResponse(fixture, Path.LEGACY, IPV4_HEADER_BYTES)
            val current = deliveredFreshResponse(fixture, Path.VALIDATED_METADATA, IPV4_HEADER_BYTES)
            check(legacy.contentEquals(current)) {
                "Legacy and validated-metadata delivery differed for ${fixture.name}"
            }
        }
        listOf(fixtures.first(), fixtures.last()).forEach { fixture ->
            val legacyHit = deliveredCacheHit(fixture, Path.LEGACY, IPV4_HEADER_BYTES)
            val currentHit = deliveredCacheHit(fixture, Path.VALIDATED_METADATA, IPV4_HEADER_BYTES)
            check(legacyHit.contentEquals(currentHit)) {
                "Legacy and validated-metadata cache hits differed for ${fixture.name}"
            }
            val clientQueries = coalescedQueries(fixture)
            val legacyCoalesced = coalescedResponses(fixture, Path.LEGACY, clientQueries)
            val currentCoalesced = coalescedResponses(fixture, Path.VALIDATED_METADATA, clientQueries)
            check(legacyCoalesced.size == WAITER_COUNT + 1)
            check(currentCoalesced.size == WAITER_COUNT + 1)
            legacyCoalesced.zip(currentCoalesced).forEachIndexed { index, (legacy, current) ->
                val expectedId = (fixture.query.transactionId + index) and 0xFFFF
                check(readTransactionId(legacy) == expectedId) {
                    "Legacy coalesced response had the wrong transaction ID for client $index"
                }
                check(readTransactionId(current) == expectedId) {
                    "Metadata coalesced response had the wrong transaction ID for client $index"
                }
                check(legacy.contentEquals(current)) {
                    "Legacy and validated-metadata coalesced delivery differed for ${fixture.name} client $index"
                }
            }
        }

        val large = fixtures.last()
        val maximumBytes = DnsMessageValidator.maxClientUdpResponseBytes(
            large.query, ipHeaderBytes = IPV4_HEADER_BYTES
        )
        check(large.response.size > maximumBytes) { "Large fixture must exercise UDP truncation" }
        val delivered = deliveredFreshResponse(
            large, Path.VALIDATED_METADATA, IPV4_HEADER_BYTES
        )
        check(delivered.size <= maximumBytes) { "Large response exceeded the IPv4 UDP payload limit" }
        check((delivered[2].toInt() and 0x02) != 0) { "Large response did not set the DNS TC flag" }

        val ipv6Limit = DnsMessageValidator.maxClientUdpResponseBytes(
            large.query, ipHeaderBytes = IPV6_HEADER_BYTES
        )
        val legacyIpv6 = legacyUdpPayloadForClient(large.response, large.query, IPV6_HEADER_BYTES)
        val currentIpv6 = dnsUdpPayloadForClient(large.response, large.query, IPV6_HEADER_BYTES)
        check(legacyIpv6.contentEquals(currentIpv6)) { "Large IPv6 UDP delivery differed by path" }
        check(currentIpv6.size <= ipv6Limit) { "Large IPv6 response exceeded its UDP payload limit" }
        check((currentIpv6[2].toInt() and 0x02) != 0) {
            "Large IPv6 UDP response did not set the DNS TC flag"
        }
    }

    private fun deliveredFreshResponse(fixture: Fixture, path: Path, ipHeaderBytes: Int): ByteArray {
        val resolved = resolveResponse(fixture, path)
        return deliverUdpPayload(resolved.response, fixture.query, path, ipHeaderBytes)
    }

    private fun deliveredCacheHit(fixture: Fixture, path: Path, ipHeaderBytes: Int): ByteArray {
        val entry = resolveResponse(fixture, path).cacheEntry
        val response = entry.responseAtCurrentTime(fixture.query.transactionId)
            ?: error("Prepared cache entry expired")
        return deliverUdpPayload(response, fixture.query, path, ipHeaderBytes)
    }

    private fun deliverUdpPayload(
        response: ByteArray,
        query: ParsedDnsQuery,
        path: Path,
        ipHeaderBytes: Int
    ): ByteArray = when (path) {
        Path.LEGACY -> legacyUdpPayloadForClient(response, query, ipHeaderBytes)
        Path.VALIDATED_METADATA -> dnsUdpPayloadForClient(response, query, ipHeaderBytes)
    }

    private fun legacyUdpPayloadForClient(
        response: ByteArray,
        query: ParsedDnsQuery,
        ipHeaderBytes: Int
    ): ByteArray {
        val maximumBytes = DnsMessageValidator.maxClientUdpResponseBytes(query, ipHeaderBytes = ipHeaderBytes)
        return DnsMessageValidator.truncateResponseForClient(response, query, maximumBytes)
            ?: DnsMessageValidator.buildServFailResponse(query)
    }

    private fun coalescedQueries(fixture: Fixture): List<ParsedDnsQuery> =
        List(WAITER_COUNT + 1) { index ->
            queryWithTransactionId(fixture.query, fixture.query.transactionId + index)
        }

    private fun readTransactionId(response: ByteArray): Int =
        ((response[0].toInt() and 0xFF) shl 8) or (response[1].toInt() and 0xFF)

    private fun queryWithTransactionId(query: ParsedDnsQuery, transactionId: Int): ParsedDnsQuery {
        val wire = query.wire.copyOf()
        val normalizedId = transactionId and 0xFFFF
        wire[0] = (normalizedId ushr 8).toByte()
        wire[1] = normalizedId.toByte()
        return (DnsMessageValidator.parseQuery(wire) as? DnsQueryParseResult.Valid)?.query
            ?: error("Could not create a coalesced client query")
    }

    private fun readLegacyValidatedBody(fixture: Fixture): ByteArray? =
        DnsDohResponseValidator.readValidatedBody(
            contentType = "application/dns-message",
            contentLength = fixture.response.size.toLong(),
            stream = ByteArrayInputStream(fixture.response),
            query = fixture.query
        )

    private fun readValidatedResponse(fixture: Fixture): ValidatedDnsResponse? =
        DnsDohResponseValidator.readValidatedResponse(
            contentType = "application/dns-message",
            contentLength = fixture.response.size.toLong(),
            stream = ByteArrayInputStream(fixture.response),
            query = fixture.query
        )

    private fun truncationCount(fixture: Fixture, clientCount: Int): Int =
        if (requiresTruncation(fixture)) clientCount else 0

    private fun truncateCallCount(fixture: Fixture, path: Path, clientCount: Int): Int = when (path) {
        Path.LEGACY -> clientCount
        Path.VALIDATED_METADATA -> truncationCount(fixture, clientCount)
    }

    private fun requiresTruncation(fixture: Fixture): Boolean =
        fixture.response.size > DnsMessageValidator.maxClientUdpResponseBytes(
            fixture.query, ipHeaderBytes = IPV4_HEADER_BYTES
        )

    private fun report(scenario: Scenario, samples: List<Sample>) {
        val medianWall = checkNotNull(median(samples.map { it.wallNanos }))
        val medianCpu = median(samples.mapNotNull { it.cpuNanos })
        val medianAllocated = median(samples.mapNotNull { it.allocatedBytes })
        println(
            "DNS_RESPONSE_PARSE_BENCHMARK runtime=jvm workload=${scenario.name} " +
                "batches_per_sample=$ITERATIONS_PER_SAMPLE client_deliveries_per_batch=${scenario.clientDeliveries} " +
                "structural_body_reads_per_batch=${scenario.bodyReads} " +
                "structural_response_validation_passes_per_batch=${scenario.responseValidationPasses} " +
                "structural_cache_metadata_passes_per_batch=${scenario.cacheMetadataPasses} " +
                "structural_cache_metadata_rr_visits_per_batch=" +
                "${scenario.cacheMetadataPasses * scenario.recordCount} " +
                "structural_cache_creates_per_batch=${scenario.cacheCreates} " +
                "structural_cache_hits_per_batch=${scenario.cacheHits} " +
                "structural_udp_delivery_calls_per_batch=${scenario.clientDeliveries} " +
                "structural_udp_truncation_calls_per_batch=${scenario.udpTruncationCalls} " +
                "structural_udp_truncation_rr_scan_passes_per_batch=" +
                "${scenario.udpTruncationRecordScanPasses} " +
                "median_wall_ns_per_batch=${format(medianWall.toDouble() / ITERATIONS_PER_SAMPLE)} " +
                "median_cpu_ns_per_batch=${formatCpuOrBelowResolution(medianCpu, ITERATIONS_PER_SAMPLE)} " +
                "median_allocated_bytes_per_batch=${formatOrUnsupported(medianAllocated, ITERATIONS_PER_SAMPLE)}"
        )
    }

    private fun measure(scenario: Scenario): Sample {
        val cpuBefore = currentCpuNanos()
        val allocatedBefore = currentAllocatedBytes()
        val startedAt = System.nanoTime()
        repeat(ITERATIONS_PER_SAMPLE) { scenario.runBatch() }
        val wallNanos = System.nanoTime() - startedAt
        val cpuAfter = currentCpuNanos()
        val allocatedAfter = currentAllocatedBytes()
        return Sample(
            wallNanos = wallNanos,
            cpuNanos = if (cpuBefore != null && cpuAfter != null) cpuAfter - cpuBefore else null,
            allocatedBytes = if (allocatedBefore != null && allocatedAfter != null) {
                allocatedAfter - allocatedBefore
            } else {
                null
            }
        )
    }

    private fun currentCpuNanos(): Long? = runCatching {
        if (threadBean.isCurrentThreadCpuTimeSupported) threadBean.currentThreadCpuTime else -1L
    }.getOrNull()?.takeIf { it >= 0L }

    // ThreadMXBean accepts only a thread ID; keep the Java 11-compatible API for test runners.
    @Suppress("DEPRECATION")
    private fun currentAllocatedBytes(): Long? {
        val bean = allocationBean ?: return null
        if (!bean.isThreadAllocatedMemorySupported || !bean.isThreadAllocatedMemoryEnabled) return null
        return runCatching { bean.getThreadAllocatedBytes(Thread.currentThread().id) }
            .getOrNull()
            ?.takeIf { it >= 0L }
    }

    private fun median(values: List<Long>): Long? = values.sorted().getOrNull(values.size / 2)

    private fun formatCpuOrBelowResolution(value: Long?, iterations: Int): String = when {
        value == null -> "unsupported"
        value == 0L -> "below_resolution"
        else -> format(value.toDouble() / iterations)
    }

    private fun formatOrUnsupported(value: Long?, iterations: Int): String =
        value?.let { format(it.toDouble() / iterations) } ?: "unsupported"

    private fun format(value: Double): String = String.format(Locale.ROOT, "%.1f", value)

    private fun positiveFixture(name: String, type: Int, data: ByteArray): Fixture {
        val queryBytes = DnsTestMessages.query(type = type)
        val response = DnsTestMessages.responseWithRecords(
            queryBytes,
            answers = listOf(DnsTestResourceRecord(type = type, ttl = 60, data = data))
        )
        return fixture(name, queryBytes, response)
    }

    private fun negativeSoaFixture(): Fixture {
        val queryBytes = DnsTestMessages.query()
        val soaData = DnsTestMessages.encodedName("ns.example.com") +
            DnsTestMessages.encodedName("hostmaster.example.com") +
            uint32(1) + uint32(3_600) + uint32(600) + uint32(86_400) + uint32(300)
        val response = DnsTestMessages.responseWithRecords(
            queryBytes,
            authorities = listOf(
                DnsTestResourceRecord(type = 6, ttl = 120, data = soaData, ownerName = "example.com")
            ),
            flags = 0x8183
        )
        return fixture("negative_soa", queryBytes, response)
    }

    private fun dnssecFixture(): Fixture {
        val queryBytes = DnsTestMessages.query()
        val signature = uint16(1) + byteArrayOf(8, 2) + uint32(3_600) + uint32(2_000_000_000) +
            uint32(1_000_000_000) + uint16(1234) + DnsTestMessages.encodedName("example.com") +
            byteArrayOf(1, 2, 3)
        val response = DnsTestMessages.responseWithRecords(
            queryBytes,
            answers = listOf(
                DnsTestResourceRecord(type = 1, ttl = 60, data = byteArrayOf(192.toByte(), 0, 2, 1)),
                DnsTestResourceRecord(type = 46, ttl = 60, data = signature, ownerName = "example.com")
            )
        )
        return fixture("dnssec_rrsig", queryBytes, response)
    }

    private fun largeMultiRecordFixture(): Fixture {
        val queryBytes = DnsTestMessages.query(type = 28, edns = true, udpPayloadSize = 1232)
        val response = DnsTestMessages.responseWithRecords(
            queryBytes,
            answers = List(LARGE_RECORD_COUNT) { index ->
                DnsTestResourceRecord(type = 28, ttl = 60, data = ByteArray(16) { (index + it).toByte() })
            }
        )
        return fixture("large_aaaa_multi_record", queryBytes, response)
    }

    private fun fixture(name: String, queryBytes: ByteArray, response: ByteArray): Fixture {
        val query = (DnsMessageValidator.parseQuery(queryBytes) as? DnsQueryParseResult.Valid)?.query
            ?: error("Invalid fixture query $name")
        return Fixture(name, query, response, DnsTestMessages.records(response).size)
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
        const val WAITER_COUNT = 4
        const val IPV4_HEADER_BYTES = 20
        const val IPV6_HEADER_BYTES = 40
        const val LARGE_RECORD_COUNT = 60
        const val WARMUP_ROUNDS = 4
        const val MEASURED_ROUNDS = 7
        const val ITERATIONS_PER_SAMPLE = 500

        private val threadBean: ThreadMXBean = ManagementFactory.getThreadMXBean()
        private val allocationBean = (threadBean as? com.sun.management.ThreadMXBean)?.also { bean ->
            if (bean.isThreadAllocatedMemorySupported && !bean.isThreadAllocatedMemoryEnabled) {
                val _ = runCatching { bean.setThreadAllocatedMemoryEnabled(true) }
            }
        }

        @Volatile
        var benchmarkSink = 0L
    }
}
