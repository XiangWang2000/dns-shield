package io.github.xiangwang2000.dnsshield.data

import android.util.JsonReader
import android.util.JsonToken
import io.github.xiangwang2000.dnsshield.blocking.DomainNameNormalizer
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.blocking.RegistrableDomainResolver
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleValidation
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleValidator
import io.github.xiangwang2000.dnsshield.service.DohEndpointConfiguration
import io.github.xiangwang2000.dnsshield.service.IpAddressLiteral
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.StringReader
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Locale

private const val BACKUP_FORMAT = "dns-shield-backup"
private const val BACKUP_VERSION = 1
private const val MAX_BACKUP_ITEMS = 10_000
private const val MAX_JSON_NESTING = 3
private const val PACKAGE_NAME_PATTERN = "[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)+"
private val packageNamePattern = Regex(PACKAGE_NAME_PATTERN)

enum class DnsBackupFailure {
    FILE_TOO_LARGE,
    INVALID_JSON,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_VERSION,
    INVALID_CONTENT,
    TOO_MANY_ITEMS
}

class DnsBackupException(val failure: DnsBackupFailure) : IllegalArgumentException(
    when (failure) {
        DnsBackupFailure.FILE_TOO_LARGE -> "Backup file exceeds the supported size."
        DnsBackupFailure.INVALID_JSON -> "Backup file is not valid JSON."
        DnsBackupFailure.UNSUPPORTED_FORMAT -> "Backup file format is not supported."
        DnsBackupFailure.UNSUPPORTED_VERSION -> "Backup file version is not supported."
        DnsBackupFailure.INVALID_CONTENT -> "Backup file contains invalid settings."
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

internal data class DnsBackupMergePlan(
    val counts: DnsBackupImportCounts,
    val domainRulesToAdd: List<UserDomainRuleEntity>,
    val resolversToAdd: List<DnsServer>,
    val appsToAdd: List<BypassedApp>
)

class DnsBackupRepository(
    private val dao: DnsDao,
    private val registrableDomainResolver: () -> RegistrableDomainResolver? = { null }
) {
    suspend fun export(): ByteArray = withContext(Dispatchers.IO) {
        val snapshot = dao.getDnsBackupSnapshot()
        val payload = DnsBackupCodec.payloadFromSnapshot(snapshot, registrableDomainResolver)
        val bytes = DnsBackupCodec.encode(payload)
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
        val plan = DnsBackupMergePlanner.plan(dao.getDnsBackupSnapshot(), payload)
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

private object DnsBackupCodec {
    fun encode(payload: DnsBackupPayload): ByteArray {
        if (payload.domainRules.size + payload.customResolvers.size + payload.excludedPackageNames.size > MAX_BACKUP_ITEMS) {
            throw DnsBackupException(DnsBackupFailure.TOO_MANY_ITEMS)
        }
        val root = JSONObject()
            .put("format", BACKUP_FORMAT)
            .put("version", BACKUP_VERSION)
            .put("domainRules", JSONArray().apply {
                payload.domainRules.forEach { rule ->
                    put(
                        JSONObject()
                            .put("domain", rule.domain)
                            .put("action", rule.action)
                            .put("includeSubdomains", rule.includeSubdomains)
                    )
                }
            })
            .put("customResolvers", JSONArray().apply {
                payload.customResolvers.forEach { resolver ->
                    put(
                        JSONObject()
                            .put("name", resolver.name)
                            .put("primaryIp", resolver.primaryIp)
                            .putNullableString("secondaryIp", resolver.secondaryIp)
                            .put("allowPlaintextFallback", resolver.allowPlaintextFallback)
                            .putNullableString("primaryDohUrl", resolver.primaryDohUrl)
                            .putNullableString("primaryDohBootstrapIps", resolver.primaryDohBootstrapIps)
                            .putNullableString("secondaryDohUrl", resolver.secondaryDohUrl)
                            .putNullableString("secondaryDohBootstrapIps", resolver.secondaryDohBootstrapIps)
                    )
                }
            })
            .put("excludedApps", JSONArray().apply {
                payload.excludedPackageNames.forEach { put(it) }
            })
        return root.toString().toByteArray(Charsets.UTF_8)
    }

    fun decode(
        bytes: ByteArray,
        registrableDomainResolver: () -> RegistrableDomainResolver?
    ): DnsBackupPayload {
        val source = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: Exception) {
            throw DnsBackupException(DnsBackupFailure.INVALID_JSON)
        }

        try {
            validateJsonDocument(source)
            val root = JSONObject(source)
            if (root.requireString("format") != BACKUP_FORMAT) {
                throw DnsBackupException(DnsBackupFailure.UNSUPPORTED_FORMAT)
            }
            if (root.requireInt("version") != BACKUP_VERSION) {
                throw DnsBackupException(DnsBackupFailure.UNSUPPORTED_VERSION)
            }

            val rulesArray = root.requireArray("domainRules")
            val resolversArray = root.requireArray("customResolvers")
            val appsArray = root.requireArray("excludedApps")
            if (rulesArray.length() + resolversArray.length() + appsArray.length() > MAX_BACKUP_ITEMS) {
                throw DnsBackupException(DnsBackupFailure.TOO_MANY_ITEMS)
            }

            val rules = LinkedHashMap<RuleKey, UserDomainRuleEntity>()
            var duplicateRules = 0
            for (index in 0 until rulesArray.length()) {
                val item = rulesArray.requireObject(index)
                val action = try {
                    DomainRuleAction.valueOf(item.requireString("action"))
                } catch (_: IllegalArgumentException) {
                    throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
                }
                val includeSubdomains = item.requireBoolean("includeSubdomains")
                val validation = UserDomainRuleValidator.validate(
                    domain = item.requireString("domain"),
                    action = action,
                    includeSubdomains = includeSubdomains,
                    resolver = if (includeSubdomains) registrableDomainResolver() else null
                )
                val rule = when (validation) {
                    is UserDomainRuleValidation.Valid -> UserDomainRuleEntity(
                        domain = validation.rule.domain,
                        action = validation.rule.action.name,
                        includeSubdomains = validation.rule.includeSubdomains
                    )
                    is UserDomainRuleValidation.Invalid ->
                        throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
                }
                val key = normalizedRuleKey(rule.domain, rule.includeSubdomains)
                val existing = rules[key]
                if (existing == null) {
                    rules[key] = rule
                } else if (existing.action == rule.action) {
                    duplicateRules++
                } else {
                    throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
                }
            }

            val resolvers = mutableListOf<DnsServer>()
            var duplicateResolvers = 0
            for (index in 0 until resolversArray.length()) {
                val resolver = parseResolver(resolversArray.requireObject(index))
                val collision = resolvers.firstOrNull {
                    it.name.equals(resolver.name, ignoreCase = true) ||
                        canonicalIp(it.primaryIp) == resolver.primaryIp
                }
                if (collision == null) {
                    resolvers += resolver
                } else if (sameResolver(collision, resolver)) {
                    duplicateResolvers++
                } else {
                    throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
                }
            }

            val apps = LinkedHashSet<String>()
            var duplicateApps = 0
            for (index in 0 until appsArray.length()) {
                val packageName = appsArray.requireString(index)
                if (!packageNamePattern.matches(packageName)) {
                    throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
                }
                if (!apps.add(packageName)) duplicateApps++
            }

            return DnsBackupPayload(
                domainRules = rules.values.toList(),
                customResolvers = resolvers.toList(),
                excludedPackageNames = apps.toList(),
                duplicateDomainRulesInFile = duplicateRules,
                duplicateResolversInFile = duplicateResolvers,
                duplicateAppsInFile = duplicateApps
            )
        } catch (exception: DnsBackupException) {
            throw exception
        } catch (_: Exception) {
            throw DnsBackupException(DnsBackupFailure.INVALID_JSON)
        }
    }

    fun payloadFromSnapshot(
        snapshot: DnsBackupSnapshot,
        registrableDomainResolver: () -> RegistrableDomainResolver?
    ): DnsBackupPayload {
        val rules = LinkedHashMap<RuleKey, UserDomainRuleEntity>()
        snapshot.domainRules.forEach { existing ->
            val action = try {
                DomainRuleAction.valueOf(existing.action)
            } catch (_: IllegalArgumentException) {
                throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
            }
            val validation = UserDomainRuleValidator.validate(
                existing.domain,
                action,
                existing.includeSubdomains,
                if (existing.includeSubdomains) registrableDomainResolver() else null
            )
            val normalized = when (validation) {
                is UserDomainRuleValidation.Valid -> UserDomainRuleEntity(
                    domain = validation.rule.domain,
                    action = validation.rule.action.name,
                    includeSubdomains = validation.rule.includeSubdomains
                )
                is UserDomainRuleValidation.Invalid ->
                    throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
            }
            val key = normalizedRuleKey(normalized.domain, normalized.includeSubdomains)
            val previous = rules[key]
            if (previous != null && previous.action != normalized.action) {
                throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
            }
            rules[key] = normalized
        }

        val resolverList = validateResolverSet(
            snapshot.dnsServers.filter(DnsServer::isCustom)
        )
        val packages = LinkedHashSet<String>()
        snapshot.bypassedApps.filter(BypassedApp::isBypassed).forEach { app ->
            if (!packageNamePattern.matches(app.packageName)) {
                throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
            }
            packages += app.packageName
        }
        return DnsBackupPayload(rules.values.toList(), resolverList, packages.toList())
    }

    private fun parseResolver(item: JSONObject): DnsServer {
        val name = item.requireString("name").trim()
        if (name.isEmpty()) throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)

        val primaryIp = item.requireString("primaryIp").let { IpAddressLiteral.parse(it)?.normalized }
            ?: throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
        val secondaryIp = item.requireNullableString("secondaryIp")
            ?.trim()
            ?.takeIf(String::isNotEmpty)
            ?.let { IpAddressLiteral.parse(it)?.normalized ?: throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT) }
        val allowFallback = item.requireBoolean("allowPlaintextFallback")
        val primaryUrl = item.requireNullableString("primaryDohUrl")?.trim()?.takeIf(String::isNotEmpty)
        val primaryBootstrap = normalizeBootstrap(item.requireNullableString("primaryDohBootstrapIps"))
        val secondaryUrl = item.requireNullableString("secondaryDohUrl")?.trim()?.takeIf(String::isNotEmpty)
        val secondaryBootstrap = normalizeBootstrap(item.requireNullableString("secondaryDohBootstrapIps"))

        validateDohFields(primaryUrl, primaryBootstrap)
        validateDohFields(secondaryUrl, secondaryBootstrap)
        val resolver = DnsServer(
            name = name,
            primaryIp = primaryIp,
            secondaryIp = secondaryIp,
            isCustom = true,
            isActive = false,
            allowPlaintextFallback = allowFallback,
            primaryDohUrl = primaryUrl,
            primaryDohBootstrapIps = primaryBootstrap,
            secondaryDohUrl = secondaryUrl,
            secondaryDohBootstrapIps = secondaryBootstrap,
            resolverMode = DnsResolverMode.CONFIGURED
        )
        // The saved fallback policy requires at least one usable encrypted endpoint.
        if (!allowFallback && !DohEndpointConfiguration.hasUsableEncryptedEndpoint(resolver)) {
            throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
        }
        return resolver
    }

    private fun normalizeResolver(server: DnsServer): DnsServer {
        val item = JSONObject()
            .put("name", server.name)
            .put("primaryIp", server.primaryIp)
            .putNullableString("secondaryIp", server.secondaryIp)
            .put("allowPlaintextFallback", server.allowPlaintextFallback)
            .putNullableString("primaryDohUrl", server.primaryDohUrl)
            .putNullableString("primaryDohBootstrapIps", server.primaryDohBootstrapIps)
            .putNullableString("secondaryDohUrl", server.secondaryDohUrl)
            .putNullableString("secondaryDohBootstrapIps", server.secondaryDohBootstrapIps)
        return parseResolver(item)
    }

    private fun normalizeBootstrap(value: String?): String? {
        val parsed = DohEndpointConfiguration.parseBootstrapIpAddresses(value)
            ?: throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
        return parsed.takeIf { it.isNotEmpty() }?.joinToString(",")
    }

    private fun validateDohFields(url: String?, bootstrap: String?) {
        val error = DohEndpointConfiguration.validationError(url.orEmpty(), bootstrap.orEmpty(), strict = false)
        if (error != null) throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
    }

    private fun validateResolverSet(servers: List<DnsServer>): List<DnsServer> {
        val result = mutableListOf<DnsServer>()
        for (server in servers) {
            val normalized = normalizeResolver(server)
            val collision = result.firstOrNull {
                it.name.equals(normalized.name, ignoreCase = true) ||
                    canonicalIp(it.primaryIp) == normalized.primaryIp
            }
            if (collision == null) {
                result += normalized
            } else if (!sameResolver(collision, normalized)) {
                throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
            }
        }
        return result
    }

    private fun validateJsonDocument(source: String) {
        try {
            JsonReader(StringReader(source)).use { reader ->
                reader.isLenient = false
                if (reader.peek() != JsonToken.BEGIN_OBJECT) {
                    throw DnsBackupException(DnsBackupFailure.INVALID_JSON)
                }
                consumeJsonValue(reader, containerDepth = 0)
                if (reader.peek() != JsonToken.END_DOCUMENT) {
                    throw DnsBackupException(DnsBackupFailure.INVALID_JSON)
                }
            }
        } catch (exception: DnsBackupException) {
            throw exception
        } catch (_: Exception) {
            throw DnsBackupException(DnsBackupFailure.INVALID_JSON)
        }
    }

    private fun consumeJsonValue(reader: JsonReader, containerDepth: Int) {
        when (reader.peek()) {
            JsonToken.BEGIN_OBJECT -> {
                val depth = containerDepth + 1
                if (depth > MAX_JSON_NESTING) {
                    throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
                }
                reader.beginObject()
                while (reader.hasNext()) {
                    reader.nextName()
                    consumeJsonValue(reader, depth)
                }
                reader.endObject()
            }
            JsonToken.BEGIN_ARRAY -> {
                val depth = containerDepth + 1
                if (depth > MAX_JSON_NESTING) {
                    throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
                }
                reader.beginArray()
                while (reader.hasNext()) consumeJsonValue(reader, depth)
                reader.endArray()
            }
            JsonToken.STRING -> reader.nextString()
            JsonToken.NUMBER -> reader.nextString()
            JsonToken.BOOLEAN -> reader.nextBoolean()
            JsonToken.NULL -> reader.nextNull()
            else -> throw DnsBackupException(DnsBackupFailure.INVALID_JSON)
        }
    }
    private fun JSONObject.putNullableString(key: String, value: String?): JSONObject =
        put(key, value ?: JSONObject.NULL)

    private fun JSONObject.requireString(key: String): String {
        if (!has(key)) throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
        return opt(key) as? String ?: throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
    }

    private fun JSONObject.requireNullableString(key: String): String? {
        if (!has(key)) throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
        val value = opt(key)
        if (value == JSONObject.NULL) return null
        return value as? String ?: throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
    }

    private fun JSONObject.requireBoolean(key: String): Boolean {
        if (!has(key)) throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
        return opt(key) as? Boolean ?: throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
    }

    private fun JSONObject.requireInt(key: String): Int {
        if (!has(key)) throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
        val number = opt(key) as? Number ?: throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
        val value = number.toDouble()
        if (!value.isFinite() || value % 1.0 != 0.0 || value != BACKUP_VERSION.toDouble()) {
            throw DnsBackupException(DnsBackupFailure.UNSUPPORTED_VERSION)
        }
        return value.toInt()
    }

    private fun JSONObject.requireArray(key: String): JSONArray {
        if (!has(key)) throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
        return opt(key) as? JSONArray ?: throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)
    }

    private fun JSONArray.requireObject(index: Int): JSONObject =
        opt(index) as? JSONObject ?: throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)

    private fun JSONArray.requireString(index: Int): String =
        opt(index) as? String ?: throw DnsBackupException(DnsBackupFailure.INVALID_CONTENT)

}

internal object DnsBackupMergePlanner {
    fun plan(snapshot: DnsBackupSnapshot, payload: DnsBackupPayload): DnsBackupMergePlan {
        val ruleRows = snapshot.domainRules.associateBy { normalizedRuleKey(it.domain, it.includeSubdomains) }.toMutableMap()
        val rulesToAdd = mutableListOf<UserDomainRuleEntity>()
        var duplicateRules = payload.duplicateDomainRulesInFile
        var conflictingRules = 0
        payload.domainRules.forEach { incoming ->
            val key = normalizedRuleKey(incoming.domain, incoming.includeSubdomains)
            val current = ruleRows[key]
            when {
                current == null -> {
                    rulesToAdd += incoming
                    ruleRows[key] = incoming
                }
                current.action == incoming.action -> duplicateRules++
                else -> conflictingRules++
            }
        }

        val resolverRows = snapshot.dnsServers.toMutableList()
        val resolversToAdd = mutableListOf<DnsServer>()
        var duplicateResolvers = payload.duplicateResolversInFile
        var conflictingResolvers = 0
        payload.customResolvers.forEach { incoming ->
            val current = resolverRows.firstOrNull {
                it.name.equals(incoming.name, ignoreCase = true) ||
                    canonicalIp(it.primaryIp) == incoming.primaryIp
            }
            when {
                current == null -> {
                    resolversToAdd += incoming.copy(id = 0, isCustom = true, isActive = false)
                    resolverRows += incoming.copy(id = 0, isCustom = true, isActive = false)
                }
                current.isCustom && sameResolver(current, incoming) -> duplicateResolvers++
                else -> conflictingResolvers++
            }
        }

        val appRows = snapshot.bypassedApps.associateBy(BypassedApp::packageName).toMutableMap()
        val appsToAdd = mutableListOf<BypassedApp>()
        var duplicateApps = payload.duplicateAppsInFile
        var conflictingApps = 0
        payload.excludedPackageNames.forEach { packageName ->
            val current = appRows[packageName]
            when {
                current == null -> {
                    val app = BypassedApp(packageName, packageName, isBypassed = true)
                    appsToAdd += app
                    appRows[packageName] = app
                }
                current.isBypassed -> duplicateApps++
                else -> conflictingApps++
            }
        }

        return DnsBackupMergePlan(
            counts = DnsBackupImportCounts(
                domainRules = DnsBackupCategoryCounts(
                    added = rulesToAdd.size,
                    duplicates = duplicateRules,
                    conflicts = conflictingRules
                ),
                customResolvers = DnsBackupCategoryCounts(
                    added = resolversToAdd.size,
                    duplicates = duplicateResolvers,
                    conflicts = conflictingResolvers
                ),
                excludedApps = DnsBackupCategoryCounts(
                    added = appsToAdd.size,
                    duplicates = duplicateApps,
                    conflicts = conflictingApps
                )
            ),
            domainRulesToAdd = rulesToAdd,
            resolversToAdd = resolversToAdd,
            appsToAdd = appsToAdd
        )
    }

}

private data class RuleKey(val domain: String, val includeSubdomains: Boolean)

private fun normalizedRuleKey(domain: String, includeSubdomains: Boolean): RuleKey =
    RuleKey(DomainNameNormalizer.normalize(domain) ?: domain.trim().lowercase(Locale.ROOT), includeSubdomains)

private fun canonicalIp(value: String): String =
    IpAddressLiteral.parse(value)?.normalized ?: value.trim()

private fun sameResolver(left: DnsServer, right: DnsServer): Boolean =
    left.isCustom &&
        right.isCustom &&
        left.name.equals(right.name, ignoreCase = true) &&
        canonicalIp(left.primaryIp) == canonicalIp(right.primaryIp) &&
        canonicalIp(left.secondaryIp.orEmpty()) == canonicalIp(right.secondaryIp.orEmpty()) &&
        left.allowPlaintextFallback == right.allowPlaintextFallback &&
        left.primaryDohUrl == right.primaryDohUrl &&
        left.primaryDohBootstrapIps == right.primaryDohBootstrapIps &&
        left.secondaryDohUrl == right.secondaryDohUrl &&
        left.secondaryDohBootstrapIps == right.secondaryDohBootstrapIps