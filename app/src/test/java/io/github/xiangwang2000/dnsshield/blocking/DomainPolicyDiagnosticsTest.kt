package io.github.xiangwang2000.dnsshield.blocking

import io.github.xiangwang2000.dnsshield.R
import java.io.File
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

class DomainPolicyDiagnosticsTest {
    @Test
    fun displaysNotLoadedPolicyWithoutClaimingBuiltInRules() {
        assertEquals(
            listOf(RulePolicyMessage(R.string.rule_policy_source_unloaded)),
            DomainPolicyDiagnostics.details(RulePolicyStatus.NotLoaded)
        )
    }

    @Test
    fun logsNotConfiguredAndKeepsBuiltInBlockingWhenActiveFileIsMissing() {
        val filesDirectory = Files.createTempDirectory("dns-shield-diagnostics-missing-").toFile()

        val assembly = RuntimeDomainPolicy.assemble(filesDirectory)

        assertEquals(CompiledBlocklistStatus.NotConfigured, assembly.compiledBlocklistStatus)
        assertEquals(
            RulePolicyMessage(R.string.rule_policy_no_compiled_list),
            DomainPolicyDiagnostics.message(assembly.compiledBlocklistStatus)
        )
        assertTrue(assembly.matcher.shouldBlock("admob.com"))
        assertFalse(assembly.matcher.shouldBlock("github.com"))
    }

    @Test
    fun logsLoadedCountAndKeepsBuiltInBlockingForFourEntryArtifact() {
        val filesDirectory = Files.createTempDirectory("dns-shield-diagnostics-loaded-").toFile()
        val activeFile = RuntimeDomainPolicy.activeBlocklistFile(filesDirectory)
        prepareParentDirectory(activeFile)
        activeFile.writeBytes(Base64.getDecoder().decode(
            Files.readString(findRepositoryFixture(), StandardCharsets.US_ASCII).trim()
        ))

        val assembly = RuntimeDomainPolicy.assemble(filesDirectory)

        assertEquals(CompiledBlocklistStatus.Loaded(entryCount = 4), assembly.compiledBlocklistStatus)
        assertEquals(
            RulePolicyMessage(R.string.rule_policy_compiled_loaded, listOf(4)),
            DomainPolicyDiagnostics.message(assembly.compiledBlocklistStatus)
        )
        assertTrue(assembly.matcher.shouldBlock("admob.com"))
        assertTrue(assembly.matcher.shouldBlock("github.com"))
        assertFalse(assembly.matcher.shouldBlock("example.com"))
    }

    @Test
    fun logsRejectedReasonAndKeepsBuiltInBlockingForMalformedArtifact() {
        val filesDirectory = Files.createTempDirectory("dns-shield-diagnostics-rejected-").toFile()
        val activeFile = RuntimeDomainPolicy.activeBlocklistFile(filesDirectory)
        prepareParentDirectory(activeFile)
        activeFile.writeText("not a compiled blocklist")

        val assembly = RuntimeDomainPolicy.assemble(filesDirectory)

        val rejected = assertIs<CompiledBlocklistStatus.Rejected>(assembly.compiledBlocklistStatus)
        val log = DomainPolicyDiagnostics.message(rejected)
        assertEquals(
            RulePolicyMessage(R.string.rule_policy_compiled_rejected, listOf(rejected.reason)),
            log
        )
        assertTrue(assembly.matcher.shouldBlock("admob.com"))
        assertFalse(assembly.matcher.shouldBlock("github.com"))
    }

    @Test
    fun displaysSourceValidationAndPublicSuffixDegradationSeparately() {
        val lines = DomainPolicyDiagnostics.details(
            RulePolicyStatus(
                source = RuleBlocklistSource.APK_BUNDLED,
                sourceName = "Pinned list",
                sourceRevision = "revision-123",
                sourceDate = "2026-08-23",
                entryCount = 102_972,
                validation = RuleBlocklistValidation.APK_VERIFIED,
                degradationReason = RulePolicyMessage(
                    R.string.rule_policy_raw_reason,
                    listOf("本機 override 無效，已改用 APK 清單")
                ),
                publicSuffixStatus = PublicSuffixResolverStatus.Rejected("bad PSL asset")
            )
        )

        assertEquals(
            listOf(
                RulePolicyMessage(R.string.rule_policy_source_bundled, listOf("Pinned list")),
                RulePolicyMessage(R.string.rule_policy_revision, listOf("revision-123")),
                RulePolicyMessage(R.string.rule_policy_date, listOf("2026-08-23")),
                RulePolicyMessage(R.string.rule_policy_rule_count, listOf(102_972)),
                RulePolicyMessage(R.string.rule_policy_bundle_verified),
                RulePolicyMessage(
                    R.string.rule_policy_degradation,
                    listOf(RulePolicyMessage(R.string.rule_policy_raw_reason, listOf("本機 override 無效，已改用 APK 清單")))
                ),
                RulePolicyMessage(R.string.rule_policy_psl_exact_only, listOf("bad PSL asset"))
            ),
            lines
        )
    }

    private fun prepareParentDirectory(file: File) {
        val parent = requireNotNull(file.parentFile)
        check(parent.mkdirs() || parent.isDirectory)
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
