package io.github.xiangwang2000.dnsshield.data

import android.util.JsonReader
import android.util.JsonToken
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.blocking.RegistrableDomainResolver
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleValidation
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleValidator
import io.github.xiangwang2000.dnsshield.service.DohEndpointConfiguration
import io.github.xiangwang2000.dnsshield.service.IpAddressLiteral
import org.json.JSONArray
import org.json.JSONObject
import java.io.StringReader
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

private const val BACKUP_FORMAT = "dns-shield-backup"
private const val BACKUP_VERSION = 1
private const val MAX_BACKUP_ITEMS = 10_000
private const val MAX_JSON_NESTING = 3
private const val PACKAGE_NAME_PATTERN = "[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)+"
private val packageNamePattern = Regex(PACKAGE_NAME_PATTERN)

internal object DnsBackupCodec {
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

            val rules = LinkedHashMap<BackupRuleKey, UserDomainRuleEntity>()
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
                val key = normalizedBackupRuleKey(rule.domain, rule.includeSubdomains)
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
            val resolverIndex = DnsResolverIndex()
            var duplicateResolvers = 0
            for (index in 0 until resolversArray.length()) {
                val resolver = parseResolver(resolversArray.requireObject(index))
                val collision = resolverIndex.findBackupCollision(resolver)
                if (collision == null) {
                    resolvers += resolver
                    resolverIndex.add(resolver)
                } else if (sameBackupResolver(collision, resolver)) {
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
        val rules = LinkedHashMap<BackupRuleKey, UserDomainRuleEntity>()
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
            val key = normalizedBackupRuleKey(normalized.domain, normalized.includeSubdomains)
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
        val resolverIndex = DnsResolverIndex()
        for (server in servers) {
            val normalized = normalizeResolver(server)
            val collision = resolverIndex.findBackupCollision(normalized)
            if (collision == null) {
                result += normalized
                resolverIndex.add(normalized)
            } else if (!sameBackupResolver(collision, normalized)) {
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
