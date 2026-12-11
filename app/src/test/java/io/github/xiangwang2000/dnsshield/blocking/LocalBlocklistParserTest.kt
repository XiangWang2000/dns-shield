package io.github.xiangwang2000.dnsshield.blocking

import java.io.ByteArrayInputStream
import java.nio.charset.MalformedInputException
import java.nio.charset.StandardCharsets.UTF_8
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class LocalBlocklistParserTest {
    @Test
    fun parsesTextAndSupportedHostsFormsWithCommentsAndNormalization() {
        val source = "\uFEFF" + """# comment
BÜCHER.Example. # inline comment
0.0.0.0 Ads.Example TRACKER.Example
127.0.0.1 bücher.example
::1 localhost
192.0.2.1 first.example second.example
||ad.example^
localhost
multi.example another.example
bad..example
"""

        val preview = parse(source.toByteArray(UTF_8))

        assertEquals(
            setOf("xn--bcher-kva.example", "ads.example", "tracker.example"),
            preview.domains
        )
        assertEquals(1, preview.duplicates)
        assertEquals(6, preview.skipped)
    }

    @Test
    fun skipsAdblockCosmeticRulesWithoutLosingPlainOrHostsEntries() {
        val source = """## Ordinary section header
plain.example # comment with ## punctuation
0.0.0.0 blocked.example # hosts comment
news.example##.banner
blog.example#@#.notice
shop.example#?#.sponsor
widgets.example#@$?#.tile
"""

        val preview = parse(source.toByteArray(UTF_8))

        assertEquals(setOf("plain.example", "blocked.example"), preview.domains)
        assertEquals(0, preview.duplicates)
        assertEquals(4, preview.skipped)
    }

    @Test
    fun acceptsInputAtByteLimitAndRejectsTheFirstExtraByte() {
        val atLimit = ByteArray(LocalBlocklistParser.MAX_BYTES) { ' '.code.toByte() }
        assertEquals(emptySet(), parse(atLimit).domains)

        val tooLarge = ByteArray(LocalBlocklistParser.MAX_BYTES + 1) { ' '.code.toByte() }
        val exception = assertFailsWith<LocalBlocklistLimitException> { parse(tooLarge) }
        assertEquals(LocalBlocklistLimit.BYTES, exception.limit)
    }

    @Test
    fun rejectsMoreThanTheUniqueDomainLimit() {
        val source = buildString {
            repeat(LocalBlocklistParser.MAX_DOMAINS + 1) { index ->
                append("domain").append(index).append(".example\n")
            }
        }.toByteArray(UTF_8)

        val exception = assertFailsWith<LocalBlocklistLimitException> { parse(source) }
        assertEquals(LocalBlocklistLimit.DOMAINS, exception.limit)
    }

    @Test
    fun skipsIdnaNormalizedNumericIpAndCountsLongUnsupportedLineOnce() {
        val normalizedNumericIp = "１２７.０.０.１"
        assertEquals("127.0.0.1", DomainNameNormalizer.normalize(normalizedNumericIp))
        val longUnsupportedLine = "192.0.2.1 " + "x ".repeat(1_000_000)
        val source = "$normalizedNumericIp\n$longUnsupportedLine\n"

        val preview = parse(source.toByteArray(UTF_8))

        assertEquals(emptySet(), preview.domains)
        assertEquals(0, preview.duplicates)
        assertEquals(2, preview.skipped)
    }

    @Test
    fun rejectsMalformedUtf8InsteadOfSilentlyReplacingBytes() {
        val malformed = byteArrayOf(0xC3.toByte(), 0x28)

        assertFailsWith<MalformedInputException> { parse(malformed) }
    }

    @Test
    fun preservesDomainsAndCountsAcrossGeneratedTextVariations() {
        val random = Random(0xB10C)
        val names = List(16) { "sample$it.example" }

        repeat(32) { sample ->
            val expectedDomains = linkedSetOf<String>()
            var expectedDuplicates = 0
            var expectedSkipped = 0
            val source = buildString {
                repeat(96) {
                    val name = names[random.nextInt(names.size)]
                    val syntax = random.nextInt(7)
                    when (syntax) {
                        in 0..2 -> if (!expectedDomains.add(name)) expectedDuplicates++
                        in 3..5 -> expectedSkipped++
                    }
                    val entry = when (syntax) {
                        0 -> " $name # description"
                        1 -> "0.0.0.0\t" + name.uppercase() + "."
                        2 -> "127.0.0.1 $name"
                        3 -> "192.0.2.1 $name"
                        4 -> "*.$name"
                        5 -> "||$name^"
                        else -> "# $name"
                    }
                    append(entry)
                    append(if (random.nextBoolean()) "\n" else "\r\n")
                }
            }

            val preview = parse(source.toByteArray(UTF_8))
            assertEquals(expectedDomains, preview.domains, "sample $sample")
            assertEquals(expectedDuplicates, preview.duplicates, "sample $sample")
            assertEquals(expectedSkipped, preview.skipped, "sample $sample")
        }
    }

    private fun parse(bytes: ByteArray): LocalBlocklistPreview =
        LocalBlocklistParser.parse(ByteArrayInputStream(bytes))
}
