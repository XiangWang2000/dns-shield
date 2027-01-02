package io.github.xiangwang2000.dnsshield.data

import io.github.xiangwang2000.dnsshield.blocking.DomainNameNormalizer
import java.util.Locale

internal data class DnsBackupMergePlan(
    val counts: DnsBackupImportCounts,
    val domainRulesToAdd: List<UserDomainRuleEntity>,
    val resolversToAdd: List<DnsServer>,
    val appsToAdd: List<BypassedApp>
)

internal object DnsBackupMergePlanner {
    fun plan(snapshot: DnsBackupSnapshot, payload: DnsBackupPayload): DnsBackupMergePlan {
        val ruleRows = snapshot.domainRules.associateBy { normalizedBackupRuleKey(it.domain, it.includeSubdomains) }.toMutableMap()
        val rulesToAdd = mutableListOf<UserDomainRuleEntity>()
        var duplicateRules = payload.duplicateDomainRulesInFile
        var conflictingRules = 0
        payload.domainRules.forEach { incoming ->
            val key = normalizedBackupRuleKey(incoming.domain, incoming.includeSubdomains)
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

        val resolverIndex = DnsResolverIndex(snapshot.dnsServers)
        val resolversToAdd = mutableListOf<DnsServer>()
        var duplicateResolvers = payload.duplicateResolversInFile
        var conflictingResolvers = 0
        payload.customResolvers.forEach { incoming ->
            val current = resolverIndex.findBackupCollision(incoming)
            when {
                current == null -> {
                    val resolver = incoming.copy(id = 0, isCustom = true, isActive = false)
                    resolversToAdd += resolver
                    resolverIndex.add(resolver)
                }
                current.isCustom && sameBackupResolver(current, incoming) -> duplicateResolvers++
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

    fun requireExportable(snapshot: DnsBackupSnapshot, plan: DnsBackupMergePlan) {
        val projected = DnsBackupSnapshot(
            domainRules = snapshot.domainRules + plan.domainRulesToAdd,
            dnsServers = snapshot.dnsServers + plan.resolversToAdd,
            bypassedApps = snapshot.bypassedApps + plan.appsToAdd
        )
        if (DnsBackupCodec.encode(projected).size > DnsBackupRepository.MAX_BACKUP_BYTES) {
            throw DnsBackupException(DnsBackupFailure.FILE_TOO_LARGE)
        }
    }
}

internal data class BackupRuleKey(val domain: String, val includeSubdomains: Boolean)

internal fun normalizedBackupRuleKey(domain: String, includeSubdomains: Boolean): BackupRuleKey =
    BackupRuleKey(DomainNameNormalizer.normalize(domain) ?: domain.trim().lowercase(Locale.ROOT), includeSubdomains)

internal fun sameBackupResolver(left: DnsServer, right: DnsServer): Boolean =
    left.isCustom &&
        right.isCustom &&
        left.name.equals(right.name, ignoreCase = true) &&
        normalizedResolverIp(left.primaryIp) == normalizedResolverIp(right.primaryIp) &&
        normalizedResolverIp(left.secondaryIp).orEmpty() == normalizedResolverIp(right.secondaryIp).orEmpty() &&
        left.allowPlaintextFallback == right.allowPlaintextFallback &&
        left.primaryDohUrl == right.primaryDohUrl &&
        left.primaryDohBootstrapIps == right.primaryDohBootstrapIps &&
        left.secondaryDohUrl == right.secondaryDohUrl &&
        left.secondaryDohBootstrapIps == right.secondaryDohBootstrapIps
