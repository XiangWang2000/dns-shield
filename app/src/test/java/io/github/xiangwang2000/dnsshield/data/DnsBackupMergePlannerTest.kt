package io.github.xiangwang2000.dnsshield.data

import kotlin.test.Test
import kotlin.test.assertEquals

class DnsBackupMergePlannerTest {
    @Test
    fun firstResolverMatchingNameOrPrimaryDeterminesConflictOrDuplicate() {
        val incoming = resolver("Shared", "192.0.2.1")
        val payload = DnsBackupPayload(
            domainRules = emptyList(),
            customResolvers = listOf(incoming),
            excludedPackageNames = emptyList()
        )

        fun counts(first: DnsServer, second: DnsServer) = DnsBackupMergePlanner.plan(
            DnsBackupSnapshot(
                domainRules = emptyList(),
                dnsServers = listOf(first, second),
                bypassedApps = emptyList()
            ),
            payload
        ).counts.customResolvers

        val collisions = listOf(
            resolver("Shared", "192.0.2.2"),
            resolver("Other", "192.0.2.1")
        )
        for (collision in collisions) {
            val conflict = counts(collision, incoming)
            assertEquals(0, conflict.duplicates, collision.name)
            assertEquals(1, conflict.conflicts, collision.name)

            val duplicate = counts(incoming, collision)
            assertEquals(1, duplicate.duplicates, collision.name)
            assertEquals(0, duplicate.conflicts, collision.name)
        }
    }

    private fun resolver(name: String, primaryIp: String) = DnsServer(
        name = name,
        primaryIp = primaryIp,
        secondaryIp = null,
        isCustom = true
    )
}
