package io.github.xiangwang2000.dnsshield.blocking

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

internal object LocalBlocklistParser {
    const val MAX_BYTES = 4 * 1024 * 1024
    const val MAX_DOMAINS = 50_000

    fun parse(input: InputStream): LocalBlocklistPreview {
        val bytes = readBounded(input)
        val decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val text = decoder.decode(ByteBuffer.wrap(bytes)).toString().removePrefix("\uFEFF")

        val domains = LinkedHashSet<String>()
        var duplicates = 0
        var skipped = 0

        fun addCandidate(candidate: String) {
            val normalized = DomainNameNormalizer.normalize(candidate)
            if (normalized == null || isIpLiteral(normalized) || normalized in LOCALHOST_ENTRIES) {
                skipped++
                return
            }
            if (normalized in domains) {
                duplicates++
                return
            }
            if (domains.size == MAX_DOMAINS) {
                throw LocalBlocklistLimitException(LocalBlocklistLimit.DOMAINS)
            }
            domains.add(normalized)
        }

        text.lineSequence().forEach { line ->
            val commentStart = line.indexOf('#')
            if (commentStart > 0 && !line[commentStart - 1].isWhitespace() &&
                adblockCosmeticSeparator.matchesAt(line, commentStart)
            ) {
                skipped++
                return@forEach
            }
            val content = if (commentStart < 0) line.trim() else line.substring(0, commentStart).trim()
            if (content.isEmpty()) return@forEach

            val tokens = WhitespaceTokenIterator(content)
            if (!tokens.hasNext()) return@forEach
            val first = tokens.next()
            when (first) {
                "0.0.0.0", "127.0.0.1" -> {
                    if (!tokens.hasNext()) {
                        skipped++
                    } else {
                        while (tokens.hasNext()) addCandidate(tokens.next())
                    }
                }
                else -> {
                    if (tokens.hasNext()) {
                        // Unsupported assignments and multi-name lines count once per line.
                        skipped++
                    } else {
                        addCandidate(first)
                    }
                }
            }
        }

        return LocalBlocklistPreview(domains, duplicates, skipped)
    }

    // Cosmetic selectors and their exceptions begin at the first unseparated '#'.
    private val adblockCosmeticSeparator = Regex("""#@?(?:[?%^]|\$\??)?#""")

    private fun readBounded(input: InputStream): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(BUFFER_SIZE)
        var total = 0

        while (true) {
            val remaining = MAX_BYTES - total
            val count = input.read(buffer, 0, minOf(buffer.size, remaining + 1))
            if (count < 0) break
            if (count == 0) {
                val nextByte = input.read()
                if (nextByte < 0) break
                if (total == MAX_BYTES) {
                    throw LocalBlocklistLimitException(LocalBlocklistLimit.BYTES)
                }
                output.write(nextByte)
                total++
                continue
            }
            if (count > remaining) {
                throw LocalBlocklistLimitException(LocalBlocklistLimit.BYTES)
            }
            output.write(buffer, 0, count)
            total += count
        }

        return output.toByteArray()
    }

    private fun isIpLiteral(value: String): Boolean =
        ':' in value || value.all { it in '0'..'9' || it == '.' }

    private val LOCALHOST_ENTRIES = setOf(
        "localhost",
        "localhost.localdomain",
        "localhost6",
        "localhost6.localdomain6",
        "ip6-localhost",
        "ip6-loopback"
    )

    private const val BUFFER_SIZE = 8 * 1024

    private class WhitespaceTokenIterator(private val text: String) : Iterator<String> {
        private var position = 0

        override fun hasNext(): Boolean {
            while (position < text.length && text[position].isWhitespace()) position++
            return position < text.length
        }

        override fun next(): String {
            if (!hasNext()) throw NoSuchElementException()
            val start = position
            while (position < text.length && !text[position].isWhitespace()) position++
            return text.substring(start, position)
        }
    }
}

/**
 * [duplicates] counts valid candidates already present after normalization. [skipped] counts
 * invalid or conventional candidates individually, and each unsupported nonempty line once.
 */
internal data class LocalBlocklistPreview(
    val domains: Set<String>,
    val duplicates: Int,
    val skipped: Int
)

internal enum class LocalBlocklistLimit {
    BYTES,
    DOMAINS
}

internal class LocalBlocklistLimitException(
    val limit: LocalBlocklistLimit,
    val remainingDomains: Int? = null
) :
    IOException("Local blocklist exceeds the ${limit.name.lowercase()} limit")
