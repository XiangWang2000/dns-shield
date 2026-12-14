package io.github.xiangwang2000.dnsshield.blocking

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class CompiledPublicSuffixListTest {
    @Test
    fun readsSharedCompilerFixtureAndPinnedSourceHash() {
        val resolver = readSharedFixture()

        assertEquals(9, resolver.exactRuleCount)
        assertEquals(2, resolver.wildcardRuleCount)
        assertEquals(2, resolver.exceptionRuleCount)
        assertEquals(
            "73eccadbfd06a1e7e5ca4cbb001fcdb39d65f04766588281e2fa4c677cf5a72b",
            resolver.sourceSha256Hex
        )
    }

    @Test
    fun resolvesIcannMultiLabelAndPrivateSuffixBoundaries() {
        val resolver = readSharedFixture()

        assertEquals("example.com", resolver.registrableDomain(" ADS.EXAMPLE.COM "))
        assertEquals("example.co.uk", resolver.registrableDomain("a.b.example.co.uk"))
        assertEquals("tenant.github.io", resolver.registrableDomain("ads.tenant.github.io"))
        assertEquals("site.blogspot.com", resolver.registrableDomain("cdn.site.blogspot.com"))
        assertNull(resolver.registrableDomain("github.io"))
        assertNull(resolver.registrableDomain("co.uk"))
    }

    @Test
    fun appliesWildcardRulesWithoutCrossingTheirMatchedSuffix() {
        val resolver = readSharedFixture()

        assertEquals("a.b.ck", resolver.registrableDomain("a.b.ck"))
        assertNull(resolver.registrableDomain("b.ck"))
        assertNull(resolver.registrableDomain("foo.kawasaki.jp"))
        assertEquals(
            "a.foo.kawasaki.jp",
            resolver.registrableDomain("a.foo.kawasaki.jp")
        )
    }

    @Test
    fun exceptionRulesOverrideMatchingWildcards() {
        val resolver = readSharedFixture()

        assertEquals("www.ck", resolver.registrableDomain("www.ck"))
        assertEquals("www.ck", resolver.registrableDomain("a.www.ck"))
        assertEquals(
            "city.kawasaki.jp",
            resolver.registrableDomain("city.kawasaki.jp")
        )
        assertEquals(
            "city.kawasaki.jp",
            resolver.registrableDomain("a.city.kawasaki.jp")
        )
    }

    @Test
    fun unknownSuffixUsesThePublicSuffixDefaultRule() {
        val resolver = readSharedFixture()

        assertEquals("example.unknown", resolver.registrableDomain("a.example.unknown"))
        assertNull(resolver.registrableDomain("unknown"))
    }

    @Test
    fun rejectsUnusableDomainInputs() {
        val resolver = readSharedFixture()

        assertNull(resolver.registrableDomain(""))
        assertNull(resolver.registrableDomain(" unknown "))
        assertNull(resolver.registrableDomain(".example.com"))
        assertNull(resolver.registrableDomain("example.com."))
        assertNull(resolver.registrableDomain("a..example.com"))
        assertNull(resolver.registrableDomain("-bad.example.com"))
        assertNull(resolver.registrableDomain("bad-.example.com"))
        assertNull(resolver.registrableDomain("bad domain.example"))
        assertNull(resolver.registrableDomain("公司.cn"))
    }

    @Test
    fun requiresPrivateRulesAndRejectsUnsupportedFlags() {
        val artifact = decodeSharedFixture()

        val withoutPrivate = artifact.clone().apply {
            ByteBuffer.wrap(this).order(ByteOrder.LITTLE_ENDIAN).putInt(12, 0)
        }
        assertFailsWith<IllegalArgumentException> {
            CompiledPublicSuffixList.fromByteBuffer(ByteBuffer.wrap(withoutPrivate))
        }

        val unsupportedFlags = artifact.clone().apply {
            ByteBuffer.wrap(this).order(ByteOrder.LITTLE_ENDIAN).putInt(12, 3)
        }
        assertFailsWith<IllegalArgumentException> {
            CompiledPublicSuffixList.fromByteBuffer(ByteBuffer.wrap(unsupportedFlags))
        }
    }

    @Test
    fun rejectsTruncatedAndTrailingArtifacts() {
        val artifact = decodeSharedFixture()

        assertFailsWith<IllegalArgumentException> {
            CompiledPublicSuffixList.fromByteBuffer(
                ByteBuffer.wrap(artifact.copyOf(artifact.size - 1))
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CompiledPublicSuffixList.fromByteBuffer(
                ByteBuffer.wrap(artifact + byteArrayOf(0))
            )
        }
    }

    @Test
    fun rejectsRuleMarkersInsideEncodedRules() {
        val sourceHash = ByteArray(32)
        val malformedRule = "bad.*.rule".toByteArray(StandardCharsets.UTF_8)
        val artifact = ByteBuffer.allocate(60 + 2 + malformedRule.size)
            .order(ByteOrder.LITTLE_ENDIAN)
            .put("DNSHPS01".toByteArray(StandardCharsets.US_ASCII))
            .putInt(1)
            .putInt(1)
            .putInt(1)
            .putInt(0)
            .putInt(0)
            .put(sourceHash)
            .putShort(malformedRule.size.toShort())
            .put(malformedRule)
            .array()

        assertFailsWith<IllegalArgumentException> {
            CompiledPublicSuffixList.fromByteBuffer(ByteBuffer.wrap(artifact))
        }
    }

    @Test
    fun rejectsUnsortedRuleTables() {
        val sourceHash = ByteArray(32)
        val artifact = ByteBuffer.allocate(60 + 2 + 3 + 2 + 2)
            .order(ByteOrder.LITTLE_ENDIAN)
            .put("DNSHPS01".toByteArray(StandardCharsets.US_ASCII))
            .putInt(1)
            .putInt(1)
            .putInt(2)
            .putInt(0)
            .putInt(0)
            .put(sourceHash)
            .putShort(3.toShort())
            .put("com".toByteArray(StandardCharsets.UTF_8))
            .putShort(2.toShort())
            .put("ck".toByteArray(StandardCharsets.UTF_8))
            .array()

        assertFailsWith<IllegalArgumentException> {
            CompiledPublicSuffixList.fromByteBuffer(ByteBuffer.wrap(artifact))
        }
    }

    @Test
    fun indexedSuffixLookupsMatchTheReferenceAcrossEveryFixtureRule() {
        val resolver = readSharedFixture()
        val exactRules = listOf("blogspot.com", "ck", "co.uk", "com", "github.io", "io", "jp", "org", "uk")
        val wildcardRules = listOf("ck", "kawasaki.jp")
        val exceptionRules = listOf("city.kawasaki.jp", "www.ck")
        val endings = exactRules + listOf(
            "tenant.github.io", "site.blogspot.com", "a.b.ck", "foo.ck",
            "city.kawasaki.jp", "www.ck", "example.unknown"
        )
        val prefixes = listOf("", "a.", "a.b.", "_sip._tcp.", "x._sip._tcp.")

        val inputs = endings.flatMap { ending -> prefixes.map { it + ending } } +
            listOf(
                "", "unknown", ".example.com", "example.com.", "a..example.com",
                "-bad.example.com", "bad-.example.com", "bad domain.example",
                "公司.cn", "A.B.CO.UK", " ADS.EXAMPLE.COM ", "a_b.co.uk",
                "\u212A.com", "a/b.example.com", "a!b.example.com"
            )

        for (input in inputs) {
            assertEquals(
                referenceRegistrableDomain(input, exactRules, wildcardRules, exceptionRules),
                resolver.registrableDomain(input),
                input
            )
        }
    }

    @Test
    fun suffixIndexChecksFullNamesWhenBucketsCollide() {
        // These unequal suffixes have identical reverse hashes.
        assertEquals("pa.test".reversed().hashCode(), "2c.test".reversed().hashCode())
        val resolver = CompiledPublicSuffixList.fromByteBuffer(
            ByteBuffer.wrap(encodeExactRules(listOf("bar.net", "foo.com", "pa.test")))
        )
        assertEquals("x.pa.test", resolver.registrableDomain("x.pa.test"))
        assertEquals("2c.test", resolver.registrableDomain("x.2c.test"))

        assertEquals("x.bar.net", resolver.registrableDomain("x.bar.net"))
        assertEquals("x.foo.com", resolver.registrableDomain("x.foo.com"))
        assertEquals("foo.net", resolver.registrableDomain("x.foo.net"))
    }

    private fun referenceRegistrableDomain(
        domain: String,
        exactRules: List<String>,
        wildcardRules: List<String>,
        exceptionRules: List<String>
    ): String? {
        val normalized = domain.lowercase().trim()
        val usable = normalized.isNotEmpty() &&
            normalized != "unknown" &&
            !normalized.startsWith('.') &&
            !normalized.endsWith('.') &&
            ".." !in normalized &&
            normalized.all { it.code in 0x21..0x7E } &&
            normalized.none { it == '/' || it == '*' || it == '!' } &&
            normalized.split('.').all { it.isNotEmpty() && !it.startsWith('-') && !it.endsWith('-') }
        if (!usable) return null

        val labels = normalized.split('.')
        if (labels.size < 2) return null
        var prevailingRuleLabels = 1
        var exceptionRuleLabels = 0
        for (index in labels.indices) {
            val suffix = labels.subList(index, labels.size).joinToString(".")
            val suffixLabelCount = labels.size - index
            if (suffix in exceptionRules) exceptionRuleLabels = maxOf(exceptionRuleLabels, suffixLabelCount)
            if (suffix in exactRules) prevailingRuleLabels = maxOf(prevailingRuleLabels, suffixLabelCount)
            if (index > 0 && suffix in wildcardRules) {
                prevailingRuleLabels = maxOf(prevailingRuleLabels, suffixLabelCount + 1)
            }
        }
        val publicSuffixLabels = if (exceptionRuleLabels > 0) exceptionRuleLabels - 1 else prevailingRuleLabels
        if (labels.size <= publicSuffixLabels) return null
        return labels.takeLast(publicSuffixLabels + 1).joinToString(".")
    }

    private fun encodeExactRules(rules: List<String>): ByteArray {
        val encodedRules = rules.sorted().map { it.toByteArray(StandardCharsets.UTF_8) }
        val payloadSize = encodedRules.sumOf { Short.SIZE_BYTES + it.size }
        val artifact = ByteBuffer.allocate(60 + payloadSize).order(ByteOrder.LITTLE_ENDIAN)
        artifact.put("DNSHPS01".toByteArray(StandardCharsets.US_ASCII))
            .putInt(1)
            .putInt(1)
            .putInt(encodedRules.size)
            .putInt(0)
            .putInt(0)
            .put(ByteArray(32))
        for (rule in encodedRules) {
            artifact.putShort(rule.size.toShort()).put(rule)
        }
        return artifact.array()
    }

    private fun readSharedFixture(): CompiledPublicSuffixList =
        CompiledPublicSuffixList.fromByteBuffer(ByteBuffer.wrap(decodeSharedFixture()))

    private fun decodeSharedFixture(): ByteArray {
        val encoded = Files.readString(findRepositoryFixture(), StandardCharsets.US_ASCII)
        return Base64.getDecoder().decode(encoded.trim())
    }

    private fun findRepositoryFixture(): Path {
        val relative = Paths.get(
            "tools",
            "tests",
            "fixtures",
            "public_suffix.bin.base64"
        )
        var directory: Path? = Paths.get(System.getProperty("user.dir")).toAbsolutePath()
        repeat(4) {
            val current = directory ?: return@repeat
            val candidate = current.resolve(relative)
            if (Files.isRegularFile(candidate)) return candidate
            directory = current.parent
        }
        error("Unable to locate repository fixture: $relative")
    }
}
