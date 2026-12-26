package io.github.xiangwang2000.dnsshield.service

import android.os.Debug
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Manually run on a device to measure foreground-independent event and UDP cache-hit costs. */
@RunWith(AndroidJUnit4::class)
class DnsBackgroundCostInstrumentedBenchmarkTest {
    @Test
    fun reportsDecisionRecordingAndCachedUdpResponseCosts() {
        val results = JSONObject()
        results.put("model", android.os.Build.MODEL)
        results.put("api_level", android.os.Build.VERSION.SDK_INT)
        results.put("warmup_rounds", WARMUP_ROUNDS)
        results.put("event_warmup_rounds", EVENT_WARMUP_ROUNDS)
        results.put("sample_rounds", SAMPLE_ROUNDS)
        results.put("decision_recording", benchmarkDecisionRecording())
        results.put("cache_hit_udp_delivery", benchmarkCacheHits())

        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue("benchmark sink was optimized away", benchmarkSink != 0L)
        checkNotNull(context.getExternalFilesDir(null))
            .resolve("dns-background-cost.android-benchmark.json").writeText(results.toString())
    }

    private fun benchmarkDecisionRecording(): JSONObject {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val published = AtomicReference<List<DnsDecisionEvent>>(emptyList())
        try {
            val buffer = DnsDecisionEventBuffer(scope, publish = published::set)
            val domains = Array(DOMAIN_COUNT) { "host-$it.benchmark.example" }
            val workloads = listOf(
                "repeated_domain" to REPEATED_EVENT_ITERATIONS,
                "rotating_64_domains" to ROTATING_EVENT_ITERATIONS
            )
            val report = JSONObject()
            for ((name, iterations) in workloads) {
                val operation = Operation { index ->
                    buffer.record(
                        if (name == "repeated_domain") domains[0]
                        else domains[index % domains.size],
                        DnsDecisionReason.USER_RULE,
                        DnsDecision.ALLOW
                    )
                }
                repeat(EVENT_WARMUP_ROUNDS) { runBatch(iterations, operation) }
                buffer.clear()
                val samples = List(SAMPLE_ROUNDS) { measureBatch(iterations, operation) }
                benchmarkSink += samples.sumOf { it.elapsedNanos }
                buffer.setForeground(true)

                val events = published.get()
                val expectedEvents = if (name == "repeated_domain") 1 else DOMAIN_COUNT
                assertEquals("$name event count", expectedEvents, events.size)
                if (name == "repeated_domain") {
                    assertEquals(iterations.toLong() * SAMPLE_ROUNDS, events.single().recordCount)
                } else {
                    val expectedPerDomain = iterations.toLong() / DOMAIN_COUNT * SAMPLE_ROUNDS
                    assertTrue(events.all { it.recordCount == expectedPerDomain })
                }
                buffer.setForeground(false)
                report.put(name, summarize(samples, iterations))
                report.put("${name}_event_count", events.size)
            }
            return report
        } finally {
            scope.cancel()
        }
    }

    private fun benchmarkCacheHits(): JSONObject {
        val report = JSONObject()
        for (scenario in CACHE_SCENARIOS) {
            val (name, recordCount, iterations, layout) = scenario
            val queryWire = queryWire()
            val parsedQuery = (DnsMessageValidator.parseQuery(queryWire) as? DnsQueryParseResult.Valid)
                ?.query ?: error("Benchmark query was rejected")
            val response = responseWithAaaaRecords(parsedQuery, scenario)
            val entry = DnsResponseCacheEntry.create(response, parsedQuery) { 0L }
                ?: error("Benchmark response was not cacheable")
            val limit = DnsMessageValidator.maxClientUdpResponseBytes(parsedQuery)
            val shouldTruncate = response.size > limit
            val cached = checkNotNull(entry.responseForUdp(parsedQuery, ipHeaderBytes = 20))
            val deliveryPath = when {
                !shouldTruncate -> "fits_udp"
                cached.size <= limit -> "cached_prefix"
                else -> "validate_and_truncate"
            }
            assertEquals(name, shouldTruncate && layout == Layout.SIMPLE, cached.size < response.size)
            val expected = checkNotNull(DnsMessageValidator.truncateResponseForClient(response, parsedQuery, limit))
                .copyOf()
            ByteBuffer.wrap(expected).putShort(0, CHECK_TRANSACTION_ID.toShort())

            fun deliver(transactionId: Int): ByteArray {
                parsedQuery.wire[0] = (transactionId ushr 8).toByte()
                parsedQuery.wire[1] = transactionId.toByte()
                val payload = checkNotNull(entry.responseForUdp(parsedQuery, ipHeaderBytes = 20))
                return dnsUdpPayloadForClient(payload, parsedQuery, ipHeaderBytes = 20)
            }

            val correctness = deliver(CHECK_TRANSACTION_ID)
            assertArrayEquals(name, expected, correctness)
            if (layout == Layout.SIMPLE) {
                val retained = minOf(recordCount, (limit - parsedQuery.questionEndOffset) / AAAA_RECORD_BYTES)
                assertEquals(parsedQuery.questionEndOffset + retained * AAAA_RECORD_BYTES, correctness.size)
                assertEquals(retained, readUnsignedShort(correctness, 6))
            }
            assertEquals(CHECK_TRANSACTION_ID, readUnsignedShort(correctness, 0))
            assertEquals(shouldTruncate, readUnsignedShort(correctness, 2) and 0x0200 != 0)
            assertTrue(
                "Delivered response was invalid for $name",
                DnsMessageValidator.validateResponse(
                    correctness,
                    parsedQuery,
                    expectedTransactionId = CHECK_TRANSACTION_ID
                ).isValid
            )

            val operation = Operation { index ->
                val udp = deliver(FIRST_TRANSACTION_ID + index)
                benchmarkSink += udp.size + readUnsignedShort(udp, 0)
            }
            repeat(WARMUP_ROUNDS) { runBatch(iterations, operation) }
            val samples = List(SAMPLE_ROUNDS) { measureBatch(iterations, operation) }
            report.put(
                name,
                summarize(samples, iterations).put("response_bytes", response.size)
                    .put("udp_bytes", correctness.size).put("udp_truncated", shouldTruncate)
                    .put("delivery_path", deliveryPath)
            )
        }
        return report
    }

    private fun queryWire(): ByteArray {
        val labels = listOf("cache", "benchmark", "example")
        val wire = ByteArray(12 + labels.sumOf { it.length + 1 } + 1 + 4 + 11)
        wire[0] = (FIRST_TRANSACTION_ID ushr 8).toByte()
        wire[1] = FIRST_TRANSACTION_ID.toByte()
        wire[2] = 0x01
        wire[5] = 0x01
        wire[11] = 0x01 // One EDNS OPT record.
        var offset = 12
        for (label in labels) {
            wire[offset++] = label.length.toByte()
            label.encodeToByteArray().copyInto(wire, offset)
            offset += label.length
        }
        wire[offset++] = 0
        wire[offset++] = 0
        wire[offset++] = 28
        wire[offset++] = 0
        wire[offset++] = 1
        byteArrayOf(0, 0, 41, 4, 0xD0.toByte(), 0, 0, 0, 0, 0, 0)
            .copyInto(wire, offset)
        return wire
    }

    private enum class Layout { SIMPLE, CNAME, SOA, LITERAL_OWNER }

    private data class CacheScenario(
        val name: String,
        val count: Int,
        val iterations: Int,
        val layout: Layout = Layout.SIMPLE
    )

    private fun responseWithAaaaRecords(query: ParsedDnsQuery, scenario: CacheScenario): ByteArray {
        val response = ByteBuffer.allocate(DnsMessageValidator.MAX_DNS_RESPONSE_BYTES)
        response.put(query.wire, 0, query.questionEndOffset)
        response.putShort(2, 0x8180.toShort())
        response.putShort(6, scenario.count.toShort())
        response.putShort(10, 0)
        val questionOwner = 0xc00c.toShort()
        var addressOwner = questionOwner
        if (scenario.layout == Layout.CNAME) {
            // The first answer aliases the question to www.<question>.
            response.putShort(questionOwner).putShort(5).putShort(1).putInt(60).putShort(6)
            addressOwner = (0xc000 or response.position()).toShort()
            response.put(3.toByte()).put("www".encodeToByteArray()).putShort(questionOwner)
        }
        val firstAddress = if (scenario.layout == Layout.CNAME) 1 else 0
        for (index in firstAddress until scenario.count) {
            if (index == 0 && scenario.layout == Layout.LITERAL_OWNER) {
                response.put(query.wire, 12, query.questionEndOffset - 12 - 4)
            } else {
                response.putShort(addressOwner)
            }
            response.putShort(28).putShort(1).putInt(60).putShort(16)
            response.putInt(0x20010db8).putLong(0L).putInt(index)
        }
        if (scenario.layout == Layout.SOA) {
            // Even a complex record beyond the UDP cut must disable the cached prefix.
            response.putShort(8, 1)
            response.putShort(questionOwner).putShort(6).putShort(1).putInt(60).putShort(24)
            response.putShort(questionOwner).putShort(questionOwner)
            response.putInt(1).putInt(3600).putInt(600).putInt(86400).putInt(60)
        }
        return response.array().copyOf(response.position())
    }

    private fun interface Operation { fun run(index: Int) }

    private fun runBatch(iterations: Int, operation: Operation) {
        repeat(iterations) { operation.run(it) }
    }

    private fun measureBatch(iterations: Int, operation: Operation): Sample {
        val allocatedBefore = allocatedBytes()
        val cpuBefore = Debug.threadCpuTimeNanos()
        val wallBefore = System.nanoTime()
        runBatch(iterations, operation)
        val wall = System.nanoTime() - wallBefore
        val cpuAfter = Debug.threadCpuTimeNanos()
        val allocatedAfter = allocatedBytes()
        return Sample(
            elapsedNanos = wall,
            cpuNanos = if (cpuBefore >= 0 && cpuAfter >= cpuBefore) cpuAfter - cpuBefore else null,
            allocatedBytes = if (allocatedBefore != null && allocatedAfter != null && allocatedAfter >= allocatedBefore) {
                allocatedAfter - allocatedBefore
            } else {
                null
            }
        )
    }

    private fun allocatedBytes(): Long? =
        Debug.getRuntimeStat("art.gc.bytes-allocated")?.toLongOrNull()

    private fun summarize(samples: List<Sample>, iterations: Int): JSONObject {
        fun perOperation(values: List<Long?>): Long? {
            val measured = values.filterNotNull().map { it / iterations }.sorted()
            return measured.getOrNull(measured.size / 2)
        }
        return JSONObject()
            .put("iterations_per_sample", iterations)
            .put("median_wall_ns_per_operation", perOperation(samples.map { it.elapsedNanos }))
            .put("median_thread_cpu_ns_per_operation", perOperation(samples.map { it.cpuNanos }))
            .put("median_allocated_bytes_per_operation", perOperation(samples.map { it.allocatedBytes }))
            .put("valid_samples", samples.count { it.cpuNanos != null && it.allocatedBytes != null })
    }

    private data class Sample(
        val elapsedNanos: Long,
        val cpuNanos: Long?,
        val allocatedBytes: Long?
    )

    private companion object {
        // The event workload runs first. Let ART compile it before recording steady-state samples.
        const val EVENT_WARMUP_ROUNDS = 30
        const val WARMUP_ROUNDS = 10
        const val SAMPLE_ROUNDS = 5
        const val DOMAIN_COUNT = 64
        const val REPEATED_EVENT_ITERATIONS = 20_000
        const val ROTATING_EVENT_ITERATIONS = 12_800
        const val FIRST_TRANSACTION_ID = 0x1200
        const val CHECK_TRANSACTION_ID = 0x2A4C
        const val AAAA_RECORD_BYTES = 28
        val CACHE_SCENARIOS = listOf(
            CacheScenario("small_aaaa", 1, 10_000),
            CacheScenario("large_aaaa_near_udp_limit", 60, 1_000),
            CacheScenario("large_aaaa_16k", 570, 256),
            CacheScenario("large_cname_aaaa", 60, 1_000, Layout.CNAME),
            CacheScenario("large_aaaa_with_soa", 60, 1_000, Layout.SOA),
            CacheScenario("large_aaaa_literal_owner", 60, 1_000, Layout.LITERAL_OWNER)
        )

        @Volatile
        var benchmarkSink = 0L
    }
}
