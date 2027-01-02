package io.github.xiangwang2000.dnsshield.data

import androidx.room.*
import kotlinx.coroutines.flow.Flow

@Dao
interface DnsDao {
    // User domain rules
    @Query("SELECT * FROM user_domain_rules ORDER BY domain COLLATE NOCASE ASC, includeSubdomains ASC")
    fun getUserDomainRulesFlow(): Flow<List<UserDomainRuleEntity>>

    @Query("SELECT * FROM user_domain_rules ORDER BY domain COLLATE NOCASE ASC, includeSubdomains ASC")
    suspend fun getUserDomainRulesList(): List<UserDomainRuleEntity>

    @Query("SELECT * FROM user_domain_rules WHERE domain = :domain AND includeSubdomains = :includeSubdomains LIMIT 1")
    suspend fun getUserDomainRule(domain: String, includeSubdomains: Boolean): UserDomainRuleEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertUserDomainRule(rule: UserDomainRuleEntity)

    @Transaction
    suspend fun saveUserDomainRule(
        rule: UserDomainRuleEntity,
        expectedRevision: String?
    ): Boolean {
        val existing = getUserDomainRule(rule.domain, rule.includeSubdomains)
        if (existing != null && existing.action != rule.action) {
            if (expectedRevision == null || existing.revision != expectedRevision) return false
        } else if (expectedRevision != null && existing?.revision != expectedRevision) {
            if (existing?.action == rule.action) return true
            return false
        }
        insertUserDomainRule(rule)
        return true
    }

    @Query(
        "DELETE FROM user_domain_rules WHERE domain = :domain " +
            "AND includeSubdomains = :includeSubdomains AND revision = :expectedRevision"
    )
    suspend fun deleteUserDomainRule(
        domain: String,
        includeSubdomains: Boolean,
        expectedRevision: String
    ): Int

    @Transaction
    suspend fun replaceUserDomainRule(rule: UserDomainRuleEntity): UserDomainRuleEntity? {
        val previous = getUserDomainRule(rule.domain, rule.includeSubdomains)
        insertUserDomainRule(rule)
        return previous
    }

    @Transaction
    suspend fun restoreUserDomainRule(
        domain: String,
        includeSubdomains: Boolean,
        expectedRevision: String,
        previous: UserDomainRuleEntity?
    ): Boolean {
        if (previous == null) {
            return deleteUserDomainRule(domain, includeSubdomains, expectedRevision) == 1
        }
        val current = getUserDomainRule(domain, includeSubdomains) ?: return false
        if (current.revision != expectedRevision) return false
        insertUserDomainRule(previous)
        return true
    }

    // Bypassed Apps
    @Query("SELECT * FROM bypassed_apps ORDER BY appName COLLATE NOCASE ASC")
    fun getBypassedAppsFlow(): Flow<List<BypassedApp>>

    @Query("SELECT * FROM bypassed_apps ORDER BY appName COLLATE NOCASE ASC")
    suspend fun getBypassedAppsList(): List<BypassedApp>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertBypassedApp(app: BypassedApp)

    @Query("DELETE FROM bypassed_apps WHERE packageName = :packageName")
    suspend fun deleteBypassedAppByPackage(packageName: String)

    // DNS Servers
    @Query("SELECT * FROM dns_servers ORDER BY isCustom ASC, id ASC")
    fun getDnsServersFlow(): Flow<List<DnsServer>>

    @Query("SELECT * FROM dns_servers ORDER BY isCustom ASC, id ASC")
    suspend fun getDnsServersList(): List<DnsServer>

    @Query("SELECT * FROM dns_servers WHERE isActive = 1 ORDER BY id LIMIT 1")
    suspend fun getActiveDnsServer(): DnsServer?

    @Query("SELECT * FROM dns_servers WHERE isActive = 1 ORDER BY id LIMIT 1")
    fun getActiveDnsServerFlow(): Flow<DnsServer?>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertDnsServer(server: DnsServer)

    @Query("SELECT * FROM dns_servers WHERE id = :serverId LIMIT 1")
    suspend fun getDnsServerById(serverId: Int): DnsServer?

    @Query("DELETE FROM dns_servers WHERE id = :serverId")
    suspend fun deleteDnsServerById(serverId: Int): Int

    @Query("UPDATE dns_servers SET allowPlaintextFallback = :allow WHERE id = :serverId")
    suspend fun updatePlaintextFallback(serverId: Int, allow: Boolean): Int

    @Query("UPDATE dns_servers SET isActive = 1 WHERE id = :serverId")
    suspend fun activateDnsById(serverId: Int): Int

    @Query("UPDATE dns_servers SET isActive = 0 WHERE id != :serverId")
    suspend fun deactivateOtherDns(serverId: Int): Int

    @Transaction
    suspend fun setActiveDnsServer(serverId: Int): Boolean {
        val affectedRows = activateDnsById(serverId)
        if (affectedRows == 0) {
            return false
        }
        deactivateOtherDns(serverId)
        return true
    }

    @Transaction
    suspend fun deleteDnsServerSafely(serverId: Int): Boolean {
        // A stale dialog must never change the selected provider implicitly.
        val target = getDnsServerById(serverId) ?: return false
        if (!target.isCustom || target.isActive || getActiveDnsServer() == null) return false
        return deleteDnsServerById(serverId) > 0
    }

    @Transaction
    suspend fun getDnsBackupSnapshot(): DnsBackupSnapshot = DnsBackupSnapshot(
        domainRules = getUserDomainRulesList(),
        dnsServers = getDnsServersList(),
        bypassedApps = getBypassedAppsList()
    )

    @Transaction
    suspend fun applyDnsBackup(payload: DnsBackupPayload): DnsBackupImportCounts {
        val snapshot = DnsBackupSnapshot(
            domainRules = getUserDomainRulesList(),
            dnsServers = getDnsServersList(),
            bypassedApps = getBypassedAppsList()
        )
        val plan = DnsBackupMergePlanner.plan(snapshot, payload)
        DnsBackupMergePlanner.requireExportable(snapshot, plan)
        plan.domainRulesToAdd.forEach { insertUserDomainRule(it) }
        plan.resolversToAdd.forEach { insertDnsServer(it) }
        plan.appsToAdd.forEach { insertBypassedApp(it) }
        return plan.counts
    }
}
