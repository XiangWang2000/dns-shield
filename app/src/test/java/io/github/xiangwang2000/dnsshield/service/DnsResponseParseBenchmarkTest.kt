package io.github.xiangwang2000.dnsshield.service

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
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
        val recordCount: Int,
        val benchmarkCacheHit: Boolean = false,
        val expectMetadataCacheHitFallback: Boolean = false
    )

    private enum class Path(
        val label: String,
        val validationPassesPerResponse: Int,
        val usesValidatedMetadata: Boolean
    ) {
        LEGACY("legacy", validationPassesPerResponse = 3, usesValidatedMetadata = false),
        VALIDATED_METADATA("validated_metadata", validationPassesPerResponse = 1, usesValidatedMetadata = true);

        fun resolve(fixture: Fixture): ResolvedResponse = if (usesValidatedMetadata) {
            val validated = readValidatedResponse(fixture.response, fixture.query)
                ?: error("Fixture ${fixture.name} body was rejected by the metadata path")
            val entry = DnsResponseCacheEntry.create(validated) { 0L }
                ?: error("Fixture ${fixture.name} was not cacheable by the metadata path")
            ResolvedResponse(validated.wire, entry)
        } else {
            val response = readLegacyValidatedBody(fixture.response, fixture.query)
                ?: error("Fixture ${fixture.name} body was rejected by the legacy path")
            if (!DnsMessageValidator.isValidResponse(response, fixture.query)) {
                error("Fixture ${fixture.name} failed legacy service validation")
            }
            val entry = DnsResponseCacheEntry.create(response, fixture.query) { 0L }
                ?: error("Fixture ${fixture.name} was not cacheable by the legacy path")
            ResolvedResponse(response, entry)
        }

        fun cachedPayload(entry: DnsResponseCacheEntry, query: ParsedDnsQuery, ipHeaderBytes: Int): ByteArray =
            (if (usesValidatedMetadata) entry.responseForUdp(query, ipHeaderBytes)
            else entry.responseAtCurrentTime(query.transactionId))
                ?: error("Prepared cache entry expired")

        fun deliver(response: ByteArray, query: ParsedDnsQuery, ipHeaderBytes: Int): ByteArray =
            if (usesValidatedMetadata) dnsUdpPayloadForClient(response, query, ipHeaderBytes)
            else legacyUdpPayloadForClient(response, query, ipHeaderBytes)

        fun deliveryMode(previewSize: Int, fullResponseSize: Int, udpLimit: Int): UdpDeliveryMode = when {
            fullResponseSize <= udpLimit -> UdpDeliveryMode.FITS_UDP
            usesValidatedMetadata && previewSize < fullResponseSize -> UdpDeliveryMode.CACHED_PREFIX
            else -> UdpDeliveryMode.VALIDATE_AND_TRUNCATE
        }

        fun checkExpectedCacheHitMode(fixture: Fixture, mode: UdpDeliveryMode) {
            if (usesValidatedMetadata && fixture.expectMetadataCacheHitFallback) {
                check(mode == UdpDeliveryMode.VALIDATE_AND_TRUNCATE) {
                    "Fixture ${fixture.name} did not exercise the full-validation cache-hit fallback"
                }
            }
        }

        fun truncateCalls(mode: UdpDeliveryMode, clientCount: Int): Int =
            if (!usesValidatedMetadata || mode == UdpDeliveryMode.VALIDATE_AND_TRUNCATE) clientCount else 0

        fun truncatedDeliveries(mode: UdpDeliveryMode, clientCount: Int): Int =
            if (mode == UdpDeliveryMode.VALIDATE_AND_TRUNCATE) clientCount else 0
    }

    private enum class UdpDeliveryMode(val label: String) {
        FITS_UDP("fits_udp"),
        CACHED_PREFIX("cached_prefix"),
        VALIDATE_AND_TRUNCATE("validate_and_truncate")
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
        val udpTruncatedDeliveries: Int,
        val recordCount: Int,
        val runBatch: () -> Unit
    )

    private data class Sample(
        val wallNanos: Long,
        val cpuNanos: Long?,
        val allocatedBytes: Long?
    )

    private fun fixtures(): List<Fixture> = listOf(
        positiveFixture("a", type = 1, data = byteArrayOf(192.toByte(), 0, 2, 1), benchmarkCacheHit = true),
        positiveFixture("aaaa", type = 28, data = ByteArray(16) { it.toByte() }),
        negativeSoaFixture(),
        dnssecFixture(),
        largeMultiRecordFixture(),
        oversizedCnameFixture(),
        oversizedSoaFixture(),
        oversizedNonRootOwnerFixture()
    )

    private fun scenarios(fixtures: List<Fixture>): List<Scenario> = buildList {
        fixtures.forEach { fixture ->
            add(freshResponseScenario(fixture, Path.LEGACY))
            add(freshResponseScenario(fixture, Path.VALIDATED_METADATA))
        }
        fixtures.filter { it.benchmarkCacheHit }.forEach { fixture ->
            add(cacheHitScenario(fixture, Path.LEGACY))
            add(cacheHitScenario(fixture, Path.VALIDATED_METADATA))
        }
        listOf(fixtures.first(), fixtures.first { it.name == "large_aaaa_multi_record" }).forEach { fixture ->
            add(coalescedScenario(fixture, Path.LEGACY))
            add(coalescedScenario(fixture, Path.VALIDATED_METADATA))
        }
    }

    private fun freshResponseScenario(fixture: Fixture, path: Path): Scenario {
        val mode = path.deliveryMode(
            fixture.response.size,
            fixture.response.size,
            DnsMessageValidator.maxClientUdpResponseBytes(fixture.query)
        )
        val truncations = path.truncatedDeliveries(mode, clientCount = 1)
        val deliveryTruncateCalls = path.truncateCalls(mode, clientCount = 1)
        return Scenario(
            name = "${path.label}_uncached_doh_${fixture.name}",
            bodyReads = 1,
            responseValidationPasses = path.validationPassesPerResponse + deliveryTruncateCalls,
            cacheMetadataPasses = 1,
            cacheCreates = 1,
            cacheHits = 0,
            clientDeliveries = 1,
            udpTruncationCalls = deliveryTruncateCalls,
            udpTruncatedDeliveries = truncations,
            recordCount = fixture.recordCount
        ) {
            val resolved = path.resolve(fixture)
            val clientResponse = path.deliver(resolved.response, fixture.query, IPV4_HEADER_BYTES)
            benchmarkSink += resolved.cacheEntry.estimatedCacheWeightBytes + clientResponse.size
        }
    }

    private fun cacheHitScenario(fixture: Fixture, path: Path): Scenario {
        val cacheEntry = path.resolve(fixture).cacheEntry
        val preview = path.cachedPayload(cacheEntry, fixture.query, IPV4_HEADER_BYTES)
        val fullResponseSize = checkNotNull(cacheEntry.responseAtCurrentTime(fixture.query.transactionId)).size
        val udpLimit = DnsMessageValidator.maxClientUdpResponseBytes(fixture.query)
        val mode = path.deliveryMode(preview.size, fullResponseSize, udpLimit)
        path.checkExpectedCacheHitMode(fixture, mode)
        val truncations = path.truncatedDeliveries(mode, clientCount = 1)
        val deliveryTruncateCalls = path.truncateCalls(mode, clientCount = 1)
        return Scenario(
            name = "${path.label}_cache_hit_${mode.label}_${fixture.name}",
            bodyReads = 0,
            responseValidationPasses = deliveryTruncateCalls,
            cacheMetadataPasses = 0,
            cacheCreates = 0,
            cacheHits = 1,
            clientDeliveries = 1,
            udpTruncationCalls = deliveryTruncateCalls,
            udpTruncatedDeliveries = truncations,
            recordCount = fixture.recordCount
        ) {
            val response = path.cachedPayload(cacheEntry, fixture.query, IPV4_HEADER_BYTES)
            val clientResponse = path.deliver(response, fixture.query, IPV4_HEADER_BYTES)
            benchmarkSink += clientResponse.size
        }
    }

    private fun coalescedScenario(fixture: Fixture, path: Path): Scenario {
        val deliveries = WAITER_COUNT + 1
        val mode = path.deliveryMode(
            fixture.response.size,
            fixture.response.size,
            DnsMessageValidator.maxClientUdpResponseBytes(fixture.query)
        )
        val truncations = path.truncatedDeliveries(mode, deliveries)
        val deliveryTruncateCalls = path.truncateCalls(mode, deliveries)
        val clientQueries = coalescedQueries(fixture)
        return Scenario(
            name = "${path.label}_coalesced_${WAITER_COUNT}_waiters_${fixture.name}",
            bodyReads = 1,
            responseValidationPasses = path.validationPassesPerResponse + deliveryTruncateCalls,
            cacheMetadataPasses = 1,
            cacheCreates = 1,
            cacheHits = 0,
            clientDeliveries = deliveries,
            udpTruncationCalls = deliveryTruncateCalls,
            udpTruncatedDeliveries = truncations,
            recordCount = fixture.recordCount
        ) {
            val clientResponses = coalescedResponses(fixture, path, clientQueries)
            benchmarkSink += clientResponses.sumOf { it.size.toLong() }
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
            val resolved = path.resolve(fixture)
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
                            deliveredResponses += path.deliver(response, query, IPV4_HEADER_BYTES)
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
        fixtures.filter { it.benchmarkCacheHit }.forEach { fixture ->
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

        val large = fixtures.first { it.name == "large_aaaa_multi_record" }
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
        val legacyIpv6 = Path.LEGACY.deliver(large.response, large.query, IPV6_HEADER_BYTES)
        val currentIpv6 = Path.VALIDATED_METADATA.deliver(large.response, large.query, IPV6_HEADER_BYTES)
        check(legacyIpv6.contentEquals(currentIpv6)) { "Large IPv6 UDP delivery differed by path" }
        check(currentIpv6.size <= ipv6Limit) { "Large IPv6 response exceeded its UDP payload limit" }
        check((currentIpv6[2].toInt() and 0x02) != 0) {
            "Large IPv6 UDP response did not set the DNS TC flag"
        }
    }

    private fun deliveredFreshResponse(fixture: Fixture, path: Path, ipHeaderBytes: Int): ByteArray {
        val resolved = path.resolve(fixture)
        return path.deliver(resolved.response, fixture.query, ipHeaderBytes)
    }

    private fun deliveredCacheHit(fixture: Fixture, path: Path, ipHeaderBytes: Int): ByteArray {
        val entry = path.resolve(fixture).cacheEntry
        val response = path.cachedPayload(entry, fixture.query, ipHeaderBytes)
        return path.deliver(response, fixture.query, ipHeaderBytes)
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
                "structural_udp_truncated_deliveries_per_batch=" +
                "${scenario.udpTruncatedDeliveries} " +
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

    private fun positiveFixture(
        name: String,
        type: Int,
        data: ByteArray,
        benchmarkCacheHit: Boolean = false
    ): Fixture {
        val queryBytes = DnsTestMessages.query(type = type)
        val response = DnsTestMessages.responseWithRecords(
            queryBytes,
            answers = listOf(DnsTestResourceRecord(type = type, ttl = 60, data = data))
        )
        return fixture(name, queryBytes, response, benchmarkCacheHit)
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
        return fixture("large_aaaa_multi_record", queryBytes, response, benchmarkCacheHit = true)
    }

    private fun oversizedCnameFixture(): Fixture {
        val queryBytes = DnsTestMessages.query(type = 5)
        val answers = List(OVERSIZED_CNAME_COUNT) { index ->
            DnsTestResourceRecord(
                type = 5,
                ttl = 60,
                data = DnsTestMessages.encodedName("alias-$index.cdn.example"),
                ownerName = if (index == 0) null else "alias-${index - 1}.cdn.example"
            )
        }
        val response = DnsTestMessages.responseWithRecords(queryBytes, answers = answers)
        return fixture(
            "oversized_cname_chain", queryBytes, response,
            benchmarkCacheHit = true, expectMetadataCacheHitFallback = true
        )
    }

    private fun oversizedSoaFixture(): Fixture {
        val queryBytes = DnsTestMessages.query(type = 1, edns = true, udpPayloadSize = 1232)
        val soaData = DnsTestMessages.encodedName("ns.example.com") +
            DnsTestMessages.encodedName("hostmaster.example.com") +
            uint32(1) + uint32(3_600) + uint32(600) + uint32(86_400) + uint32(300)
        val soaSignatures = List(OVERSIZED_SOA_SIGNATURE_COUNT) { index ->
            val signature = uint16(6) + byteArrayOf(8, 2) + uint32(3_600) + uint32(2_000_000_000) +
                uint32(1_000_000_000) + uint16(1234 + index) + DnsTestMessages.encodedName("example.com") +
                ByteArray(OVERSIZED_SOA_SIGNATURE_BYTES) { (it + index).toByte() }
            DnsTestResourceRecord(type = 46, ttl = 60, data = signature)
        }
        val response = DnsTestMessages.responseWithRecords(
            queryBytes,
            authorities = listOf(
                DnsTestResourceRecord(type = 6, ttl = 120, data = soaData)
            ) + soaSignatures,
            flags = 0x8183
        )
        return fixture(
            "oversized_soa_with_rollover_signatures", queryBytes, response,
            benchmarkCacheHit = true, expectMetadataCacheHitFallback = true
        )
    }

    private fun oversizedNonRootOwnerFixture(): Fixture {
        val queryBytes = DnsTestMessages.query(type = 1)
        val answers = List(OVERSIZED_NON_ROOT_RECORD_COUNT) { index ->
            DnsTestResourceRecord(
                type = 1,
                ttl = 60,
                data = byteArrayOf(192.toByte(), 0, (index ushr 8).toByte(), index.toByte()),
                ownerName = "example.com"
            )
        }
        val response = DnsTestMessages.responseWithRecords(queryBytes, answers = answers)
        return fixture(
            "oversized_non_root_owner", queryBytes, response,
            benchmarkCacheHit = true, expectMetadataCacheHitFallback = true
        )
    }

    private fun fixture(
        name: String,
        queryBytes: ByteArray,
        response: ByteArray,
        benchmarkCacheHit: Boolean = false,
        expectMetadataCacheHitFallback: Boolean = false
    ): Fixture {
        val query = (DnsMessageValidator.parseQuery(queryBytes) as? DnsQueryParseResult.Valid)?.query
            ?: error("Invalid fixture query $name")
        return Fixture(
            name,
            query,
            response,
            DnsTestMessages.records(response).size,
            benchmarkCacheHit,
            expectMetadataCacheHitFallback
        )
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
        const val OVERSIZED_CNAME_COUNT = 36
        const val OVERSIZED_SOA_SIGNATURE_COUNT = 2
        const val OVERSIZED_SOA_SIGNATURE_BYTES = 700
        const val OVERSIZED_NON_ROOT_RECORD_COUNT = 80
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

private fun readLegacyValidatedBody(response: ByteArray, query: ParsedDnsQuery): ByteArray? =
    ByteArrayInputStream(response).use { stream ->
        if (response.size > DnsMessageValidator.MAX_DNS_RESPONSE_BYTES) return null
        val output = ByteArrayOutputStream(minOf(DnsMessageValidator.MAX_DNS_RESPONSE_BYTES, 1024))
        val buffer = ByteArray(1024)
        var totalBytes = 0
        while (true) {
            val remaining = DnsMessageValidator.MAX_DNS_RESPONSE_BYTES + 1 - totalBytes
            if (remaining <= 0) return null
            val bytesRead = stream.read(buffer, 0, minOf(buffer.size, remaining))
            if (bytesRead < 0) break
            if (bytesRead == 0) {
                val nextByte = stream.read()
                if (nextByte < 0) break
                totalBytes++
                if (totalBytes > DnsMessageValidator.MAX_DNS_RESPONSE_BYTES) return null
                output.write(nextByte)
                continue
            }
            totalBytes += bytesRead
            if (totalBytes > DnsMessageValidator.MAX_DNS_RESPONSE_BYTES) return null
            output.write(buffer, 0, bytesRead)
        }
        output.toByteArray().takeIf { DnsMessageValidator.isValidResponse(it, query) }
    }

private fun readValidatedResponse(response: ByteArray, query: ParsedDnsQuery): ValidatedDnsResponse? =
    DnsDohResponseValidator.readValidatedResponse(
        contentType = "application/dns-message",
        contentLength = response.size.toLong(),
        stream = ByteArrayInputStream(response),
        query = query
    )

private fun legacyUdpPayloadForClient(
    response: ByteArray,
    query: ParsedDnsQuery,
    ipHeaderBytes: Int
): ByteArray {
    val maximumBytes = DnsMessageValidator.maxClientUdpResponseBytes(query, ipHeaderBytes = ipHeaderBytes)
    return DnsMessageValidator.truncateResponseForClient(response, query, maximumBytes)
        ?: DnsMessageValidator.buildServFailResponse(query)
}
