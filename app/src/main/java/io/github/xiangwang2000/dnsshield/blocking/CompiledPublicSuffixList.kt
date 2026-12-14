package io.github.xiangwang2000.dnsshield.blocking

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import kotlin.math.max

/**
 * Deterministic Public Suffix resolver backed by the compact artifact produced by
 * `tools/build_public_suffix.py`.
 *
 * The artifact contains both ICANN and PRIVATE rules. Its validated strings are indexed once
 * per resolver and reused across policy reloads.
 */
class CompiledPublicSuffixList private constructor(
    exactRules: Array<String>,
    wildcardSuffixes: Array<String>,
    exceptionRules: Array<String>,
    sourceSha256: ByteArray
) : RegistrableDomainResolver {
    val exactRuleCount: Int = exactRules.size
    val wildcardRuleCount: Int = wildcardSuffixes.size
    val exceptionRuleCount: Int = exceptionRules.size
    private val ruleIndex = PublicSuffixRuleIndex(exactRules, wildcardSuffixes, exceptionRules)
    val sourceSha256Hex: String = sourceSha256.toHexString()

    override fun registrableDomain(domain: String): String? {
        val normalized = domain.lowercase().trim()
        // The default rule is "*". Scanning right to left visits more specific rules last.
        var suffixStart = normalized.lastIndexOf('.') + 1
        if (suffixStart == 0) return null
        var exceptionStart = -1
        var hash = 0
        for (i in normalized.lastIndex downTo 0) {
            val c = normalized[i]
            if (c.code !in 0x21..0x7E || c == '/' || c == '*' || c == '!') return null
            if (c == '.' && (i == 0 || i == normalized.lastIndex || normalized[i - 1] == '.')) return null
            if (c == '-' && (i == 0 || i == normalized.lastIndex ||
                    normalized[i - 1] == '.' || normalized[i + 1] == '.')
            ) return null

            // Keep validating the prefix even after the suffix exceeds every stored rule.
            if (normalized.length - i > ruleIndex.maxRuleLength) continue
            hash = 31 * hash + c.code
            if (i > 0 && normalized[i - 1] != '.') continue
            val types = ruleIndex.findTypes(normalized, i, hash)
            if (types and PublicSuffixRuleIndex.EXACT != 0) suffixStart = i
            if (types and PublicSuffixRuleIndex.WILDCARD != 0 && i > 0) {
                suffixStart = normalized.lastIndexOf('.', i - 2) + 1
            }
            if (types and PublicSuffixRuleIndex.EXCEPTION != 0) exceptionStart = i
        }

        // An exception itself is registrable. A public suffix without a preceding label is not.
        if (exceptionStart >= 0) return normalized.substring(exceptionStart)
        if (suffixStart == 0) return null
        return normalized.substring(normalized.lastIndexOf('.', suffixStart - 2) + 1)
    }

    companion object {
        private val MAGIC = "DNSHPS01".toByteArray(StandardCharsets.US_ASCII)
        private const val FORMAT_VERSION = 1
        private const val FLAG_INCLUDES_PRIVATE = 1
        private const val SUPPORTED_FLAGS = FLAG_INCLUDES_PRIVATE
        private const val SOURCE_SHA256_SIZE = 32
        private const val HEADER_SIZE = 60
        private const val MIN_ENCODED_RULE_SIZE = 3 // uint16 length plus one UTF-8 byte.

        fun fromByteBuffer(source: ByteBuffer): CompiledPublicSuffixList {
            val data = source
                .slice()
                .asReadOnlyBuffer()
                .order(ByteOrder.LITTLE_ENDIAN)

            require(data.remaining() >= HEADER_SIZE) {
                "Public Suffix artifact is smaller than the $HEADER_SIZE-byte header"
            }

            val magic = ByteArray(MAGIC.size)
            data.get(magic)
            require(magic.contentEquals(MAGIC)) { "Invalid Public Suffix artifact magic" }

            val version = data.int
            require(version == FORMAT_VERSION) {
                "Unsupported Public Suffix artifact version: $version"
            }

            val flags = data.int
            require(flags and SUPPORTED_FLAGS == flags) {
                "Unsupported Public Suffix artifact flags: $flags"
            }
            require(flags and FLAG_INCLUDES_PRIVATE != 0) {
                "Public Suffix artifact must include PRIVATE rules"
            }

            val exactCount = readCount(data, "exact")
            val wildcardCount = readCount(data, "wildcard")
            val exceptionCount = readCount(data, "exception")
            val sourceSha256 = ByteArray(SOURCE_SHA256_SIZE)
            data.get(sourceSha256)

            val exactRules = readRules(data, exactCount, "exact")
            val wildcardSuffixes = readRules(data, wildcardCount, "wildcard")
            val exceptionRules = readRules(data, exceptionCount, "exception")
            require(!data.hasRemaining()) {
                "Public Suffix artifact contains ${data.remaining()} trailing bytes"
            }

            return CompiledPublicSuffixList(
                exactRules = exactRules,
                wildcardSuffixes = wildcardSuffixes,
                exceptionRules = exceptionRules,
                sourceSha256 = sourceSha256
            )
        }

        private fun readCount(data: ByteBuffer, category: String): Int {
            val count = data.int
            require(count >= 0) { "Public Suffix $category rule count must be non-negative" }
            return count
        }

        private fun readRules(
            data: ByteBuffer,
            count: Int,
            category: String
        ): Array<String> {
            require(count <= data.remaining() / MIN_ENCODED_RULE_SIZE) {
                "Public Suffix $category rule count exceeds remaining artifact bytes"
            }

            var previousBytes: ByteArray? = null
            return Array(count) {
                require(data.remaining() >= Short.SIZE_BYTES) {
                    "Public Suffix $category rule length is truncated"
                }
                val length = data.short.toInt() and 0xFFFF
                require(length > 0) { "Public Suffix $category rule must not be empty" }
                require(length <= data.remaining()) {
                    "Public Suffix $category rule is truncated"
                }

                val bytes = ByteArray(length)
                data.get(bytes)
                previousBytes?.let { previous ->
                    require(compareUnsigned(previous, bytes) < 0) {
                        "Public Suffix $category rules must be strictly sorted by UTF-8 bytes"
                    }
                }
                previousBytes = bytes

                val rule = decodeUtf8(bytes)
                require(rule == rule.lowercase().trim() && isUsableDomain(rule)) {
                    "Malformed Public Suffix $category rule: $rule"
                }
                rule
            }
        }

        private fun decodeUtf8(bytes: ByteArray): String =
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()

        private fun compareUnsigned(left: ByteArray, right: ByteArray): Int {
            val commonLength = minOf(left.size, right.size)
            for (index in 0 until commonLength) {
                val difference =
                    (left[index].toInt() and 0xFF) - (right[index].toInt() and 0xFF)
                if (difference != 0) return difference
            }
            return left.size - right.size
        }

        private fun isUsableDomain(domain: String): Boolean =
            domain.isNotEmpty() &&
                domain != "unknown" &&
                !domain.startsWith('.') &&
                !domain.endsWith('.') &&
                ".." !in domain &&
                domain.all { it.code in 0x21..0x7E } &&
                domain.none { it == '/' || it == '*' || it == '!' } &&
                domain.split('.').all { label ->
                    label.isNotEmpty() && !label.startsWith('-') && !label.endsWith('-')
                }
    }
}

/** Linear probing at <= 50% occupancy. A bucket match always requires a full text comparison. */
private class PublicSuffixRuleIndex(
    exactRules: Array<String>,
    wildcardSuffixes: Array<String>,
    exceptionRules: Array<String>
) {
    private val keys: Array<String?>
    private val ruleTypes: ByteArray
    private val mask: Int
    val maxRuleLength: Int

    init {
        val ruleCount = exactRules.size + wildcardSuffixes.size + exceptionRules.size
        var capacity = 2
        val requiredCapacity = ruleCount.toLong() * 2
        while (capacity.toLong() < requiredCapacity) {
            require(capacity <= Int.MAX_VALUE / 2) { "Too many Public Suffix rules" }
            capacity = capacity shl 1
        }

        keys = arrayOfNulls(capacity)
        ruleTypes = ByteArray(capacity)
        mask = capacity - 1

        var longestRule = 0
        fun insert(rules: Array<String>, type: Int) {
            for (rule in rules) {
                longestRule = max(longestRule, rule.length)
                var slot = bucket(reverseHash(rule))
                while (keys[slot] != null && keys[slot] != rule) {
                    slot = (slot + 1) and mask
                }
                keys[slot] = rule
                ruleTypes[slot] = (ruleTypes[slot].toInt() or type).toByte()
            }
        }

        insert(exactRules, EXACT)
        insert(wildcardSuffixes, WILDCARD)
        insert(exceptionRules, EXCEPTION)
        maxRuleLength = longestRule
    }

    fun findTypes(domain: String, start: Int, hash: Int): Int {
        var slot = bucket(hash)
        while (true) {
            val key = keys[slot] ?: return 0
            if (key.length == domain.length - start && domain.endsWith(key)) {
                return ruleTypes[slot].toInt()
            }
            slot = (slot + 1) and mask
        }
    }

    private fun bucket(hash: Int): Int =
        (hash xor (hash ushr 16)) and mask

    private fun reverseHash(value: String): Int {
        var hash = 0
        for (index in value.lastIndex downTo 0) {
            hash = 31 * hash + value[index].code
        }
        return hash
    }

    companion object {
        const val EXACT = 1
        const val WILDCARD = 2
        const val EXCEPTION = 4
    }
}

private fun ByteArray.toHexString(): String {
    val digits = "0123456789abcdef"
    return buildString(size * 2) {
        for (byte in this@toHexString) {
            val value = byte.toInt() and 0xFF
            append(digits[value ushr 4])
            append(digits[value and 0x0F])
        }
    }
}
