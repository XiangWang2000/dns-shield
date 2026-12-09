package io.github.xiangwang2000.dnsshield.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        BypassedApp::class,
        DnsServer::class,
        UserDomainRuleEntity::class,
        LocalBlocklistEntity::class,
        LocalBlocklistDomainEntity::class
    ],
    version = 5,
    exportSchema = false
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun dnsDao(): DnsDao
    abstract fun localBlocklistDao(): LocalBlocklistDao

    companion object {
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `user_domain_rules` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `domain` TEXT NOT NULL,
                        `action` TEXT NOT NULL,
                        `includeSubdomains` INTEGER NOT NULL,
                        `revision` TEXT NOT NULL,
                        `updatedAtMillis` INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS `index_user_domain_rules_domain_includeSubdomains` " +
                        "ON `user_domain_rules` (`domain`, `includeSubdomains`)"
                )
            }
        }

        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE dns_servers ADD COLUMN allowPlaintextFallback INTEGER NOT NULL DEFAULT 1")
                db.execSQL("ALTER TABLE dns_servers ADD COLUMN primaryDohUrl TEXT")
                db.execSQL("ALTER TABLE dns_servers ADD COLUMN primaryDohBootstrapIps TEXT")
                db.execSQL("ALTER TABLE dns_servers ADD COLUMN secondaryDohUrl TEXT")
                db.execSQL("ALTER TABLE dns_servers ADD COLUMN secondaryDohBootstrapIps TEXT")
            }
        }

        val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE dns_servers ADD COLUMN resolverMode TEXT NOT NULL DEFAULT 'CONFIGURED'")
                insertSystemDnsPreset(db)
            }
        }

        val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS local_blocklists (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        name TEXT NOT NULL,
                        enabled INTEGER NOT NULL,
                        domainCount INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS local_blocklist_domains (
                        listId INTEGER NOT NULL,
                        domain TEXT NOT NULL,
                        PRIMARY KEY(listId, domain),
                        FOREIGN KEY(listId) REFERENCES local_blocklists(id)
                            ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS index_local_blocklist_domains_domain " +
                        "ON local_blocklist_domains (domain)"
                )
            }
        }

        private fun insertSystemDnsPreset(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                INSERT INTO dns_servers
                (name, primaryIp, secondaryIp, isCustom, isActive, allowPlaintextFallback,
                 primaryDohUrl, primaryDohBootstrapIps, secondaryDohUrl, secondaryDohBootstrapIps, resolverMode)
                VALUES ('系統 DNS', '', NULL, 0, 0, 1, NULL, NULL, NULL, NULL, 'SYSTEM')
                """.trimIndent()
            )
        }
        @Volatile
        private var INSTANCE: AppDatabase? = null

        fun getDatabase(context: Context): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                val instance = Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "dns_shield_database"
                )
                .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5)
                .addCallback(object : Callback() {
                    override fun onCreate(db: SupportSQLiteDatabase) {
                        super.onCreate(db)

                        val defaultServers = listOf(
                            arrayOf<Any>("Google DNS", "8.8.8.8", "8.8.4.4", 0, 1),
                            arrayOf<Any>("Cloudflare DNS", "1.1.1.1", "1.0.0.1", 0, 0),
                            arrayOf<Any>("AdGuard (AdBlock)", "94.140.14.14", "94.140.15.15", 0, 0),
                            arrayOf<Any>("Quad9 Secure", "9.9.9.9", "149.112.112.112", 0, 0)
                        )

                        db.beginTransaction()
                        try {
                            defaultServers.forEach { server ->
                                db.execSQL(
                                    """
                                    INSERT INTO dns_servers
                                    (name, primaryIp, secondaryIp, isCustom, isActive, allowPlaintextFallback)
                                    VALUES (?, ?, ?, ?, ?, 0)
                                    """.trimIndent(),
                                    server
                                )
                            }
                            insertSystemDnsPreset(db)
                            db.setTransactionSuccessful()
                        } finally {
                            db.endTransaction()
                        }
                    }
                })
                .build()
                INSTANCE = instance
                instance
            }
        }
    }
}
