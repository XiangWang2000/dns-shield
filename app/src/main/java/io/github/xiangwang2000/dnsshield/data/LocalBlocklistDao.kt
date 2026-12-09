package io.github.xiangwang2000.dnsshield.data

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Transaction
import io.github.xiangwang2000.dnsshield.blocking.LocalBlocklistLimit
import io.github.xiangwang2000.dnsshield.blocking.LocalBlocklistLimitException
import io.github.xiangwang2000.dnsshield.blocking.LocalBlocklistParser
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "local_blocklists")
data class LocalBlocklistEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val name: String,
    val enabled: Boolean,
    val domainCount: Int
)

@Entity(
    tableName = "local_blocklist_domains",
    primaryKeys = ["listId", "domain"],
    foreignKeys = [
        ForeignKey(
            entity = LocalBlocklistEntity::class,
            parentColumns = ["id"],
            childColumns = ["listId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index(value = ["domain"])]
)
data class LocalBlocklistDomainEntity(
    val listId: Long,
    val domain: String
)

@Dao
interface LocalBlocklistDao {
    @Query("SELECT * FROM local_blocklists ORDER BY id ASC")
    fun observeLists(): Flow<List<LocalBlocklistEntity>>

    @Query("SELECT id FROM local_blocklists WHERE enabled = 1 ORDER BY id ASC")
    suspend fun getEnabledListIds(): List<Long>

    @Query(
        """
        SELECT DISTINCT domains.domain
        FROM local_blocklist_domains AS domains
        INNER JOIN local_blocklists AS lists ON lists.id = domains.listId
        WHERE lists.enabled = 1
        ORDER BY domains.domain ASC
        """
    )
    suspend fun getEnabledDomains(): List<String>

    @Query("SELECT COUNT(*) FROM local_blocklist_domains")
    suspend fun countStoredDomains(): Int

    suspend fun remainingDomainCapacity(): Int =
        (LocalBlocklistParser.MAX_DOMAINS - countStoredDomains()).coerceAtLeast(0)

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertList(list: LocalBlocklistEntity): Long

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertDomains(domains: List<LocalBlocklistDomainEntity>)

    @Transaction
    suspend fun importList(name: String, domains: Set<String>): Long {
        val uniqueDomains = domains.toList()
        require(uniqueDomains.isNotEmpty()) { "A local blocklist must contain at least one domain." }

        val remaining = remainingDomainCapacity()
        if (uniqueDomains.size > remaining) {
            throw LocalBlocklistLimitException(LocalBlocklistLimit.DOMAINS, remaining)
        }

        val listId = insertList(
            LocalBlocklistEntity(
                name = name,
                enabled = true,
                domainCount = uniqueDomains.size
            )
        )
        insertDomains(uniqueDomains.map { LocalBlocklistDomainEntity(listId = listId, domain = it) })
        return listId
    }

    @Query("UPDATE local_blocklists SET enabled = :enabled WHERE id = :id AND enabled != :enabled")
    suspend fun setEnabled(id: Long, enabled: Boolean): Int

    @Query("DELETE FROM local_blocklists WHERE id = :id")
    suspend fun deleteList(id: Long): Int
}
