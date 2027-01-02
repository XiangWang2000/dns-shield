package io.github.xiangwang2000.dnsshield.data

import io.github.xiangwang2000.dnsshield.blocking.RegistrableDomainResolver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream

enum class DnsBackupFailure {
    FILE_TOO_LARGE,
    INVALID_JSON,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_VERSION,
    INVALID_CONTENT,
    PUBLIC_SUFFIX_UNAVAILABLE,
    TOO_MANY_ITEMS
}

class DnsBackupException(val failure: DnsBackupFailure) : IllegalArgumentException(
    when (failure) {
        DnsBackupFailure.FILE_TOO_LARGE -> "Backup file exceeds the supported size."
        DnsBackupFailure.INVALID_JSON -> "Backup file is not valid JSON."
        DnsBackupFailure.UNSUPPORTED_FORMAT -> "Backup file format is not supported."
        DnsBackupFailure.UNSUPPORTED_VERSION -> "Backup file version is not supported."
        DnsBackupFailure.INVALID_CONTENT -> "Backup file contains invalid settings."
        DnsBackupFailure.PUBLIC_SUFFIX_UNAVAILABLE -> "Public Suffix data is unavailable to validate domain rules."
        DnsBackupFailure.TOO_MANY_ITEMS -> "Backup file contains too many settings."
    }
)

data class DnsBackupCategoryCounts(
    val added: Int = 0,
    val duplicates: Int = 0,
    val conflicts: Int = 0
)

data class DnsBackupImportCounts(
    val domainRules: DnsBackupCategoryCounts,
    val customResolvers: DnsBackupCategoryCounts,
    val excludedApps: DnsBackupCategoryCounts
)

class DnsBackupImportPreview internal constructor(
    val counts: DnsBackupImportCounts,
    internal val payload: DnsBackupPayload
)

data class DnsBackupImportResult(val counts: DnsBackupImportCounts)

/** Validated, ID-free user settings held between preview and apply. */
class DnsBackupPayload internal constructor(
    val domainRules: List<UserDomainRuleEntity>,
    val customResolvers: List<DnsServer>,
    val excludedPackageNames: List<String>,
    val duplicateDomainRulesInFile: Int = 0,
    val duplicateResolversInFile: Int = 0,
    val duplicateAppsInFile: Int = 0
)

data class DnsBackupSnapshot(
    val domainRules: List<UserDomainRuleEntity>,
    val dnsServers: List<DnsServer>,
    val bypassedApps: List<BypassedApp>
)

class DnsBackupRepository(
    private val dao: DnsDao,
    private val registrableDomainResolver: () -> RegistrableDomainResolver? = { null }
) {
    suspend fun export(): ByteArray = withContext(Dispatchers.IO) {
        val bytes = DnsBackupCodec.encode(dao.getDnsBackupSnapshot())
        if (bytes.size > MAX_BACKUP_BYTES) throw DnsBackupException(DnsBackupFailure.FILE_TOO_LARGE)
        bytes
    }

    suspend fun previewImport(input: InputStream): DnsBackupImportPreview =
        withContext(Dispatchers.IO) { previewImportBytes(input.readBoundedBackup()) }

    suspend fun previewImport(bytes: ByteArray): DnsBackupImportPreview =
        withContext(Dispatchers.IO) { previewImportBytes(bytes) }

    suspend fun applyImport(preview: DnsBackupImportPreview): DnsBackupImportResult =
        withContext(Dispatchers.IO) {
            DnsBackupImportResult(dao.applyDnsBackup(preview.payload))
        }

    private suspend fun previewImportBytes(bytes: ByteArray): DnsBackupImportPreview {
        if (bytes.size > MAX_BACKUP_BYTES) throw DnsBackupException(DnsBackupFailure.FILE_TOO_LARGE)
        val payload = DnsBackupCodec.decode(bytes, registrableDomainResolver)
        val snapshot = dao.getDnsBackupSnapshot()
        val plan = DnsBackupMergePlanner.plan(snapshot, payload)
        DnsBackupMergePlanner.requireExportable(snapshot, plan)
        return DnsBackupImportPreview(plan.counts, payload)
    }

    companion object {
        const val MAX_BACKUP_BYTES: Int = 4 * 1024 * 1024
    }
}

private fun InputStream.readBoundedBackup(): ByteArray {
    val result = ByteArrayOutputStream()
    val buffer = ByteArray(8 * 1024)
    while (true) {
        val remaining = DnsBackupRepository.MAX_BACKUP_BYTES + 1 - result.size()
        if (remaining <= 0) throw DnsBackupException(DnsBackupFailure.FILE_TOO_LARGE)
        val count = read(buffer, 0, minOf(buffer.size, remaining))
        if (count < 0) break
        if (count > 0) result.write(buffer, 0, count)
    }
    if (result.size() > DnsBackupRepository.MAX_BACKUP_BYTES) {
        throw DnsBackupException(DnsBackupFailure.FILE_TOO_LARGE)
    }
    return result.toByteArray()
}
