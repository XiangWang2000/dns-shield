package io.github.xiangwang2000.dnsshield.service

internal data class DnsQuestion(
    internal val labels: List<ByteArray>,
    val type: Int,
    val clazz: Int,
    val domainName: String?
) {
    fun matches(other: DnsQuestion): Boolean =
        type == other.type && clazz == other.clazz && labels.size == other.labels.size &&
            labels.indices.all { index ->
                labels[index].contentEquals(other.labels[index], ignoreAsciiCase = true)
            }
}

internal class ParsedDnsQuery internal constructor(
    internal val wire: ByteArray,
    val question: DnsQuestion,
    internal val questionEndOffset: Int,
    internal val opcode: Int,
    val maxUdpResponseBytes: Int,
    internal val udpPayloadSizeOffset: Int?,
    internal val hasSig0: Boolean = false
) {
    val transactionId: Int
        get() = readUnsignedShort(wire, 0)
}

internal sealed interface DnsQueryParseResult {
    data class Valid(val query: ParsedDnsQuery) : DnsQueryParseResult
    data class Rejected(val reason: RejectionReason) : DnsQueryParseResult
}

internal enum class RejectionReason {
    TOO_SHORT,
    TOO_LARGE,
    RESPONSE_PACKET,
    UNSUPPORTED_OPCODE,
    QUESTION_COUNT,
    INVALID_QUESTION,
    INVALID_SECTION,
    TRAILING_DATA
}

internal enum class DnsRecordSection {
    ANSWER,
    AUTHORITY,
    ADDITIONAL
}

internal data class DnsCacheRecordMetadata(
    val type: Int,
    val section: DnsRecordSection,
    val ttlOffset: Int,
    val ttlSeconds: Long,
    val soaMinimumSeconds: Long?,
    val rrsigTypeCovered: Int?
)

/** Validated client-ID wire. A signed response can be forwarded but cannot be cached. */
internal class ValidatedDnsResponse(
    val wire: ByteArray,
    val questionType: Int,
    val responseCode: Int,
    val cacheRecords: List<DnsCacheRecordMetadata>?,
    val ipv4Cut: DnsMessageValidator.UdpCut? = null,
    val ipv6Cut: DnsMessageValidator.UdpCut? = null
)

@JvmInline
internal value class DnsResponseValidation private constructor(private val encoded: Int) {
    val isValid: Boolean
        get() = encoded >= 0

    val responseCode: Int
        get() = if (isValid) encoded and RCODE_MASK else -1

    val hasSig0: Boolean
        get() = isValid && encoded and HAS_SIG0 != 0

    companion object {
        private const val RCODE_MASK = 0x0FFF
        private const val HAS_SIG0 = 0x1000
        val Invalid = DnsResponseValidation(-1)

        fun valid(responseCode: Int, hasSig0: Boolean): DnsResponseValidation =
            DnsResponseValidation(responseCode or (if (hasSig0) HAS_SIG0 else 0))
    }
}

private fun ByteArray.contentEquals(other: ByteArray, ignoreAsciiCase: Boolean): Boolean {
    if (size != other.size) return false
    return indices.all { index ->
        val left = this[index].toInt() and 0xFF
        val right = other[index].toInt() and 0xFF
        if (ignoreAsciiCase) lowerDnsAscii(left) == lowerDnsAscii(right) else left == right
    }
}

internal fun lowerDnsAscii(value: Int): Int = if (value in 'A'.code..'Z'.code) value + 32 else value
