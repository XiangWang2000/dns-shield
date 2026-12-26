package io.github.xiangwang2000.dnsshield.service

/** Immutable cache payload with TTLs recalculated on each hit from a monotonic clock. */
internal class DnsResponseCacheEntry private constructor(
    private val responseData: ByteArray,
    private val ttlFields: Array<TtlField>,
    private val ipv4Cut: DnsMessageValidator.UdpCut?,
    private val ipv6Cut: DnsMessageValidator.UdpCut?,
    private val insertedAtMillis: Long,
    private val lifetimeMillis: Long,
    private val monotonicClock: () -> Long
) {
    internal val estimatedCacheWeightBytes: Int = estimatedCacheWeightBytes(0)

    internal fun estimatedCacheWeightBytes(keyWireByteCount: Int): Int =
        maxOf(
            MIN_CACHE_WEIGHT_BYTES,
            keyWireByteCount.coerceAtLeast(0) + responseData.size +
                CACHE_ENTRY_OVERHEAD_BYTES + ttlFields.size * TTL_FIELD_WEIGHT_BYTES
        )

    fun responseForUdp(query: ParsedDnsQuery, ipHeaderBytes: Int): ByteArray? {
        // Most cache entries fit either transport. Only precomputed cuts need the UDP limit.
        val limit = if (ipv4Cut == null && ipv6Cut == null) {
            Int.MAX_VALUE
        } else {
            DnsMessageValidator.maxClientUdpResponseBytes(query, ipHeaderBytes = ipHeaderBytes)
        }
        return responseAtCurrentTime(query.transactionId, limit)
    }

    fun responseAtCurrentTime(
        transactionId: Int = readUnsignedShort(responseData, 0),
        udpPayloadLimit: Int = Int.MAX_VALUE
    ): ByteArray? {
        val elapsedMillis = (monotonicClock() - insertedAtMillis).coerceAtLeast(0L)
        if (elapsedMillis >= lifetimeMillis) return null

        // A TCP client always gets the full answer. A changed UDP limit falls back to
        // normal delivery, which independently enforces the current client's limit.
        val cut = when {
            ipv6Cut != null && udpPayloadLimit == ipv6Cut.limit -> ipv6Cut
            ipv4Cut != null && udpPayloadLimit == ipv4Cut.limit -> ipv4Cut
            else -> null
        }
        return (cut?.copyPrefix(responseData) ?: responseData.copyOf()).also { response ->
            // Only the per-client copy gets a new ID. Signed messages are never cached.
            response[0] = (transactionId ushr 8).toByte()
            response[1] = transactionId.toByte()
            // TTLs start at whole seconds. Round age up once so remaining lifetimes round down.
            val ageSeconds = (elapsedMillis + 999L) / 1_000L
            for (field in ttlFields) {
                if (field.offset >= response.size) break
                writeUnsignedInt(response, field.offset, field.initialTtlSeconds - ageSeconds)
            }
        }
    }

    private data class TtlField(val offset: Int, val initialTtlSeconds: Long)

    companion object {
        /** Estimate payload and TTL metadata while preserving up to 500 small entries. */
        internal const val MIN_CACHE_WEIGHT_BYTES = 4_096
        private const val CACHE_ENTRY_OVERHEAD_BYTES = 256
        private const val TTL_FIELD_WEIGHT_BYTES = 64

        /** Limit cache residency to five minutes without extending any wire TTL. */
        private const val MAX_CACHE_LIFETIME_SECONDS = 300L

        fun create(
            response: ByteArray,
            query: ParsedDnsQuery,
            monotonicClock: () -> Long
        ): DnsResponseCacheEntry? {
            val validated = DnsMessageValidator.validateResponseForCache(response, query) ?: return null
            return create(validated, monotonicClock)
        }

        fun create(validated: ValidatedDnsResponse, monotonicClock: () -> Long): DnsResponseCacheEntry? {
            val ordinaryRecords = validated.cacheRecords ?: return null
            val response = validated.wire
            val flags = readUnsignedShort(response, 2)
            if (flags and 0x0200 != 0) return null

            val responseCode = validated.responseCode
            if (responseCode != 0 && responseCode != 3) return null
            if (ordinaryRecords.isEmpty()) return null

            val answerRecords = ordinaryRecords.filter { it.section == DnsRecordSection.ANSWER }
            val authoritySoas = ordinaryRecords.filter {
                it.section == DnsRecordSection.AUTHORITY && it.type == 6
            }
            val cnameOnlyAnswerWithNegativeAuthority =
                validated.questionType != 5 && validated.questionType != 255 &&
                    answerRecords.any { it.type == 5 } &&
                    answerRecords.all { it.type == 5 || (it.type == 46 && it.rrsigTypeCovered == 5) } &&
                    authoritySoas.isNotEmpty()
            val negative = responseCode == 3 || answerRecords.isEmpty() || cnameOnlyAnswerWithNegativeAuthority
            val negativeSoas = if (negative) authoritySoas else emptyList()
            if (negative && negativeSoas.isEmpty()) return null

            val negativeSoaOffsets = negativeSoas.associate { record ->
                record.ttlOffset to minOf(record.ttlSeconds, checkNotNull(record.soaMinimumSeconds))
            }
            val ttlFields = Array(ordinaryRecords.size) { index ->
                val record = ordinaryRecords[index]
                val initialTtl = negativeSoaOffsets[record.ttlOffset] ?: record.ttlSeconds
                if (initialTtl <= 0L) return null
                TtlField(record.ttlOffset, initialTtl)
            }
            val lifetimeSeconds = ttlFields.minOf { it.initialTtlSeconds }
                .coerceAtMost(MAX_CACHE_LIFETIME_SECONDS)
            val storedResponse = response.copyOf().also { copy ->
                negativeSoaOffsets.forEach { (offset, ttl) -> writeUnsignedInt(copy, offset, ttl) }
            }

            return DnsResponseCacheEntry(
                responseData = storedResponse,
                ttlFields = ttlFields,
                ipv4Cut = validated.ipv4Cut,
                ipv6Cut = validated.ipv6Cut,
                insertedAtMillis = monotonicClock(),
                lifetimeMillis = lifetimeSeconds * 1_000L,
                monotonicClock = monotonicClock
            )
        }

        private fun writeUnsignedInt(bytes: ByteArray, offset: Int, value: Long) {
            bytes[offset] = (value ushr 24).toByte()
            bytes[offset + 1] = (value ushr 16).toByte()
            bytes[offset + 2] = (value ushr 8).toByte()
            bytes[offset + 3] = value.toByte()
        }
    }
}
