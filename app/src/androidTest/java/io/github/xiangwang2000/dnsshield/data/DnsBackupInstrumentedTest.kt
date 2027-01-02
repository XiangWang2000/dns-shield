package io.github.xiangwang2000.dnsshield.data

import androidx.room.Room
import androidx.room.withTransaction
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.xiangwang2000.dnsshield.blocking.RegistrableDomainResolver
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DnsBackupInstrumentedTest {
    private lateinit var database: AppDatabase
    private lateinit var dao: DnsDao
    private lateinit var repository: DnsBackupRepository

    @Before
    fun createDatabase() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        database = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        dao = database.dnsDao()
        repository = DnsBackupRepository(dao) {
            RegistrableDomainResolver { domain -> domain }
        }
    }

    @After
    fun closeDatabase() {
        database.close()
    }

    @Test
    fun previewIsReadOnlyAndApplyRechecksConflictsInsideTheTransaction() = runBlocking {
        dao.insertUserDomainRule(
            UserDomainRuleEntity(
                domain = "conflict.example",
                action = "BLOCK",
                includeSubdomains = false
            )
        )

        val preview = repository.previewImport(backupBytes())
        assertEquals(2, preview.counts.domainRules.added)
        assertEquals(1, preview.counts.domainRules.conflicts)
        assertEquals(1, preview.counts.customResolvers.added)
        assertEquals(1, preview.counts.excludedApps.added)
        assertNull(dao.getUserDomainRule("raced.example", false))
        assertTrue(dao.getDnsServersList().isEmpty())
        assertTrue(dao.getBypassedAppsList().isEmpty())

        dao.insertUserDomainRule(
            UserDomainRuleEntity(
                domain = "raced.example",
                action = "ALLOW",
                includeSubdomains = false
            )
        )
        val applied = repository.applyImport(preview)
        assertEquals(1, applied.counts.domainRules.added)
        assertEquals(2, applied.counts.domainRules.conflicts)
        assertEquals("BLOCK", dao.getUserDomainRule("conflict.example", false)?.action)
        assertEquals("ALLOW", dao.getUserDomainRule("raced.example", false)?.action)
        assertEquals("BLOCK", dao.getUserDomainRule("fresh.example", false)?.action)

        val resolver = dao.getDnsServersList().single()
        assertTrue(resolver.isCustom)
        assertFalse(resolver.isActive)
        assertFalse(resolver.allowPlaintextFallback)
        assertEquals("https://resolver.example/dns-query", resolver.primaryDohUrl)
        assertEquals("192.0.2.54", resolver.primaryDohBootstrapIps)
        assertEquals("com.example.mail", dao.getBypassedAppsList().single().packageName)

        val reapplied = repository.applyImport(preview)
        assertEquals(1, reapplied.counts.domainRules.duplicates)
        assertEquals(2, reapplied.counts.domainRules.conflicts)
        assertEquals(1, reapplied.counts.customResolvers.duplicates)
        assertEquals(1, reapplied.counts.excludedApps.duplicates)

        val exported = repository.export().toString(Charsets.UTF_8)
        assertFalse(exported.contains("\"id\":"))
        assertFalse(exported.contains("\"revision\""))
        assertFalse(exported.contains("\"isActive\""))
    }

    @Test
    fun exportsAndRestoresEncryptedOnlyResolverWhenOnlyPrimaryCanBeResolved() = runBlocking {
        val resolver = DnsServer(
            name = "Private resolver",
            primaryIp = "192.0.2.53",
            secondaryIp = "192.0.2.54",
            isCustom = true,
            isActive = true,
            allowPlaintextFallback = true,
            primaryDohUrl = "https://primary.example.test/dns-query",
            primaryDohBootstrapIps = "192.0.2.53",
            secondaryDohUrl = "https://secondary.example.test/dns-query"
        )
        dao.insertDnsServer(resolver)
        val serverId = dao.getDnsServersList().single().id
        assertEquals(1, dao.updatePlaintextFallback(serverId, false))

        val backup = repository.export()
        assertEquals(1, dao.deleteDnsServerById(serverId))
        val preview = repository.previewImport(backup)
        assertEquals(1, preview.counts.customResolvers.added)
        assertEquals(1, repository.applyImport(preview).counts.customResolvers.added)

        assertEquals(
            resolver.copy(isActive = false, allowPlaintextFallback = false),
            dao.getDnsServersList().single().copy(id = 0)
        )
    }

    @Test
    fun rejectsEncryptedOnlyResolverWithoutAUsableEndpoint() = runBlocking {
        val backup = JSONObject(backupBytes().toString(Charsets.UTF_8))
        backup.getJSONArray("customResolvers").getJSONObject(0)
            .put("primaryDohBootstrapIps", JSONObject.NULL)

        val failure = try {
            repository.previewImport(backup.toString().toByteArray(Charsets.UTF_8))
            null
        } catch (exception: DnsBackupException) {
            exception.failure
        }
        assertEquals(DnsBackupFailure.INVALID_CONTENT, failure)
        assertTrue(dao.getDnsServersList().isEmpty())
    }

    @Test
    fun subdomainExportDoesNotLoadPslAndImportRequiresValidationBeforeWriting() = runBlocking {
        val rule = UserDomainRuleEntity(domain = "api.example.com", action = "BLOCK", includeSubdomains = true)
        dao.insertUserDomainRule(rule)
        val bytes = DnsBackupRepository(dao) { error("Export must not load the PSL") }.export()
        assertEquals("BLOCK", dao.getUserDomainRule(rule.domain, true)?.action)
        assertEquals(1, dao.deleteUserDomainRule(rule.domain, true, rule.revision))

        suspend fun expectRejected(reader: DnsBackupRepository, expected: DnsBackupFailure) {
            val failure = try {
                reader.previewImport(bytes)
                null
            } catch (exception: DnsBackupException) {
                exception.failure
            }
            assertEquals(expected, failure)
            assertNull(dao.getUserDomainRule(rule.domain, true))
        }
        expectRejected(DnsBackupRepository(dao) { null }, DnsBackupFailure.PUBLIC_SUFFIX_UNAVAILABLE)
        expectRejected(DnsBackupRepository(dao) { error("unreadable PSL") }, DnsBackupFailure.PUBLIC_SUFFIX_UNAVAILABLE)
        val forbidden = DnsBackupRepository(dao) { RegistrableDomainResolver { null } }
        expectRejected(forbidden, DnsBackupFailure.INVALID_CONTENT)

        val preview = repository.previewImport(bytes)
        assertEquals(1, repository.applyImport(preview).counts.domainRules.added)
        assertEquals("BLOCK", dao.getUserDomainRule(rule.domain, true)?.action)
        assertNull(dao.getUserDomainRule(rule.domain, false))
    }

    @Test
    fun exportStillRejectsMalformedStoredRules() {
        for (rule in listOf(
            UserDomainRuleEntity(domain = "bad..example", action = "BLOCK", includeSubdomains = true),
            UserDomainRuleEntity(domain = "ok.example", action = "INVALID", includeSubdomains = true)
        )) {
            val failure = try {
                DnsBackupCodec.encode(DnsBackupSnapshot(listOf(rule), emptyList(), emptyList()))
                null
            } catch (exception: DnsBackupException) {
                exception.failure
            }
            assertEquals(DnsBackupFailure.INVALID_CONTENT, failure)
        }
    }

    @Test
    fun exactOnlyBackupDoesNotRequirePublicSuffixData() = runBlocking {
        dao.insertUserDomainRule(
            UserDomainRuleEntity(
                domain = "exact.example",
                action = "BLOCK",
                includeSubdomains = false
            )
        )
        val repositoryWithoutPublicSuffixData = DnsBackupRepository(dao) {
            error("Exact-only rules do not need the Public Suffix List")
        }

        val bytes = repositoryWithoutPublicSuffixData.export()
        val preview = repositoryWithoutPublicSuffixData.previewImport(bytes)

        assertEquals(1, preview.counts.domainRules.duplicates)
    }

    @Test
    fun invalidItemRejectsTheWholeBackupBeforeAnyMutation() = runBlocking {
        val invalid = """
            {
              "format": "dns-shield-backup",
              "version": 1,
              "domainRules": [
                {"domain": "should-not-import.example", "action": "BLOCK", "includeSubdomains": false}
              ],
              "customResolvers": [
                {
                  "name": "Bad resolver",
                  "primaryIp": "not-an-ip",
                  "secondaryIp": null,
                  "allowPlaintextFallback": true,
                  "primaryDohUrl": null,
                  "primaryDohBootstrapIps": null,
                  "secondaryDohUrl": null,
                  "secondaryDohBootstrapIps": null
                }
              ],
              "excludedApps": ["com.example.mail"]
            }
        """.trimIndent().toByteArray(Charsets.UTF_8)

        var rejected = false
        try {
            repository.previewImport(invalid)
        } catch (exception: DnsBackupException) {
            rejected = exception.failure == DnsBackupFailure.INVALID_CONTENT
        }

        assertTrue(rejected)
        assertNull(dao.getUserDomainRule("should-not-import.example", false))
        assertTrue(dao.getDnsServersList().isEmpty())
        assertTrue(dao.getBypassedAppsList().isEmpty())
    }

    @Test
    fun strictJsonRejectsTrailingContentAndUnsupportedNesting() = runBlocking {
        val valid = backupBytes().toString(Charsets.UTF_8)
        val tooDeep = """
            {
              "format": "dns-shield-backup",
              "version": 1,
              "domainRules": [],
              "customResolvers": [],
              "excludedApps": [],
              "extension": {"one": {"two": {"three": 1}}}
            }
        """.trimIndent()
        listOf(valid + " {}", tooDeep).forEach { source ->
            var rejected = false
            try {
                repository.previewImport(source.toByteArray(Charsets.UTF_8))
            } catch (_: DnsBackupException) {
                rejected = true
            }
            assertTrue(rejected)
        }
        assertTrue(dao.getUserDomainRulesList().isEmpty())
        assertTrue(dao.getDnsServersList().isEmpty())
        assertTrue(dao.getBypassedAppsList().isEmpty())
    }
    @Test
    fun inputStreamImportStopsAtTheSharedSizeLimit() = runBlocking {
        val oversized = ByteArray(DnsBackupRepository.MAX_BACKUP_BYTES + 1)
        var rejected = false
        try {
            repository.previewImport(oversized.inputStream())
        } catch (exception: DnsBackupException) {
            rejected = exception.failure == DnsBackupFailure.FILE_TOO_LARGE
        }
        assertTrue(rejected)
    }

    @Test
    fun mergedBackupCannotExceedExportItemLimit() = runBlocking {
        database.withTransaction {
            repeat(6_000) { index ->
                dao.insertUserDomainRule(
                    UserDomainRuleEntity(
                        domain = "existing$index.example.com",
                        action = "BLOCK",
                        includeSubdomains = false
                    )
                )
            }
        }

        val overLimit = DnsBackupCodec.encode(
            DnsBackupSnapshot(
                domainRules = List(4_001) { index ->
                    UserDomainRuleEntity(
                        domain = "incoming$index.example.com",
                        action = "BLOCK",
                        includeSubdomains = false
                    )
                },
                dnsServers = emptyList(),
                bypassedApps = emptyList()
            )
        )
        var previewRejected = false
        try {
            repository.previewImport(overLimit)
        } catch (exception: DnsBackupException) {
            previewRejected = exception.failure == DnsBackupFailure.TOO_MANY_ITEMS
        }
        assertTrue(previewRejected)
        assertEquals(6_000, dao.getUserDomainRulesList().size)

        val atLimit = DnsBackupCodec.encode(
            DnsBackupSnapshot(
                domainRules = List(4_000) { index ->
                    UserDomainRuleEntity(
                        domain = "allowed$index.example.com",
                        action = "BLOCK",
                        includeSubdomains = false
                    )
                },
                dnsServers = emptyList(),
                bypassedApps = emptyList()
            )
        )
        val preview = repository.previewImport(atLimit)
        dao.insertUserDomainRule(
            UserDomainRuleEntity(
                domain = "raced.example.com",
                action = "BLOCK",
                includeSubdomains = false
            )
        )

        var applyRejected = false
        try {
            repository.applyImport(preview)
        } catch (exception: DnsBackupException) {
            applyRejected = exception.failure == DnsBackupFailure.TOO_MANY_ITEMS
        }
        assertTrue(applyRejected)
        assertEquals(6_001, dao.getUserDomainRulesList().size)
        assertNull(dao.getUserDomainRule("allowed0.example.com", false))
    }

    @Test
    fun mergedBackupCannotExceedExportByteLimit() = runBlocking {
        val existing = List(3_000) { index ->
            BypassedApp("org.existing$index." + "a".repeat(820), "Existing")
        }
        database.withTransaction {
            for (app in existing) dao.insertBypassedApp(app)
        }
        val incoming = List(2_000) { index ->
            BypassedApp("org.incoming$index." + "b".repeat(820), "Incoming")
        }
        val backup = DnsBackupCodec.encode(
            DnsBackupSnapshot(emptyList(), emptyList(), incoming)
        )
        assertTrue(backup.size < DnsBackupRepository.MAX_BACKUP_BYTES)

        val projected = DnsBackupCodec.encode(
            DnsBackupSnapshot(emptyList(), emptyList(), existing + incoming)
        )
        assertTrue(projected.size > DnsBackupRepository.MAX_BACKUP_BYTES)

        var previewRejected = false
        try {
            repository.previewImport(backup)
        } catch (exception: DnsBackupException) {
            previewRejected = exception.failure == DnsBackupFailure.FILE_TOO_LARGE
        }
        assertTrue(previewRejected)
        assertEquals(3_000, dao.getBypassedAppsList().size)
    }

    private fun backupBytes(): ByteArray = """
        {
          "format": "dns-shield-backup",
          "version": 1,
          "domainRules": [
            {"domain": "conflict.example", "action": "ALLOW", "includeSubdomains": false},
            {"domain": "raced.example", "action": "BLOCK", "includeSubdomains": false},
            {"domain": "fresh.example", "action": "BLOCK", "includeSubdomains": false}
          ],
          "customResolvers": [
            {
              "name": "Private resolver",
              "primaryIp": "192.0.2.53",
              "secondaryIp": null,
              "allowPlaintextFallback": false,
              "primaryDohUrl": "https://resolver.example/dns-query",
              "primaryDohBootstrapIps": "192.0.2.54",
              "secondaryDohUrl": null,
              "secondaryDohBootstrapIps": null
            }
          ],
          "excludedApps": ["com.example.mail"]
        }
    """.trimIndent().toByteArray(Charsets.UTF_8)
}
