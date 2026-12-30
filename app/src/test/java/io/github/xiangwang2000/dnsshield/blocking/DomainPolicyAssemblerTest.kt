package io.github.xiangwang2000.dnsshield.blocking

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class DomainPolicyAssemblerTest {
    @Test
    fun keepsBuiltInProtectionWhenCompiledBlocklistIsNotConfigured() {
        val assembly = DomainPolicyAssembler.assemble()

        assertEquals(CompiledBlocklistStatus.NotConfigured, assembly.compiledBlocklistStatus)
        assertTrue(assembly.matcher.shouldBlock("admob.com"))
        assertFalse(assembly.matcher.shouldBlock("github.com"))
    }

    @Test
    fun addsValidatedCompiledBlocklistAfterBuiltInMatcher() {
        val assembly = DomainPolicyAssembler.assemble(
            compiledBlocklistProvider = { CompiledBlocklistLoader.fromFile(writeSharedFixtureToTemporaryFile()) }
        )

        assertEquals(CompiledBlocklistStatus.Loaded(entryCount = 4), assembly.compiledBlocklistStatus)
        assertTrue(assembly.matcher.shouldBlock("admob.com"))
        assertTrue(assembly.matcher.shouldBlock("github.com"))
        assertFalse(assembly.matcher.shouldBlock("cdn.github.com"))
        assertFalse(assembly.matcher.shouldBlock("example.com"))
    }

    @Test
    fun userAllowRulesOverrideBothBuiltInAndCompiledMatchers() {
        val assembly = DomainPolicyAssembler.assemble(
            compiledBlocklistProvider = { CompiledBlocklistLoader.fromFile(writeSharedFixtureToTemporaryFile()) },
            userRules = listOf(
                UserDomainRule("admob.com", DomainRuleAction.ALLOW, includeSubdomains = false),
                UserDomainRule("github.com", DomainRuleAction.ALLOW, includeSubdomains = false)
            )
        )

        assertFalse(assembly.matcher.shouldBlock("ADMOB.COM"))
        assertFalse(assembly.matcher.shouldBlock(" github.com "))
        assertTrue(assembly.matcher.shouldBlock("doubleclick.net"))
    }

    @Test
    fun rejectsMalformedFileAndFallsBackToBuiltInMatcher() {
        val malformedFile = File.createTempFile("dns-shield-malformed-", ".bin").apply {
            writeText("not a compiled blocklist")
            deleteOnExit()
        }

        val assembly = DomainPolicyAssembler.assemble(
            compiledBlocklistProvider = { CompiledBlocklistLoader.fromFile(malformedFile) }
        )

        val rejected = assertIs<CompiledBlocklistStatus.Rejected>(
            assembly.compiledBlocklistStatus
        )
        assertTrue(rejected.reason.isNotBlank())
        assertTrue(assembly.matcher.shouldBlock("admob.com"))
        assertFalse(assembly.matcher.shouldBlock("github.com"))
    }

    @Test
    fun rejectsUnsortedCompiledArtifactBeforeAddingMatcher() {
        val artifact = ByteBuffer.allocate(40)
            .order(ByteOrder.LITTLE_ENDIAN)
            .apply {
                put("DNSHBL01".toByteArray(StandardCharsets.US_ASCII))
                putInt(1)
                putInt(1)
                putLong(2L)
                putLong(Long.MIN_VALUE)
                putLong(Long.MAX_VALUE)
                flip()
            }
        val file = File.createTempFile("dns-shield-unsorted-", ".bin").apply {
            writeBytes(artifact.array())
            deleteOnExit()
        }

        val assembly = DomainPolicyAssembler.assemble(compiledBlocklistProvider = { CompiledBlocklistLoader.fromFile(file) })

        assertIs<CompiledBlocklistStatus.Rejected>(assembly.compiledBlocklistStatus)
    }

    @Test
    fun reportsInjectedLoaderFailureWithoutDisablingBuiltInMatcher() {
        val assembly = DomainPolicyAssembler.assemble(
            compiledBlocklistProvider = { throw IllegalStateException("synthetic provider failure") }
        )

        assertEquals(
            CompiledBlocklistStatus.Rejected("synthetic provider failure"),
            assembly.compiledBlocklistStatus
        )
        assertTrue(assembly.matcher.shouldBlock("admob.com"))
    }

    private fun writeSharedFixtureToTemporaryFile(): File {
        val encoded = Files.readString(findRepositoryFixture(), StandardCharsets.US_ASCII)
        return File.createTempFile("dns-shield-blocklist-", ".bin").apply {
            writeBytes(Base64.getDecoder().decode(encoded.trim()))
            deleteOnExit()
        }
    }

    private fun findRepositoryFixture(): Path {
        val relative = Paths.get("tools", "tests", "fixtures", "blocklist.bin.base64")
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
