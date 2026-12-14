package io.github.xiangwang2000.dnsshield.data

import kotlin.test.Test
import kotlin.test.assertEquals

class DnsBackupMergePlannerTest {
    @Test
    fun earliestNameCollisionWinsOverLaterExactResolver() {
        val earlierNameCollision = resolver("Shared", "192.0.2.2")
        val laterExactResolver = resolver("Shared", "192.0.2.1")
        val payload = DnsBackupPayload(
            domainRules = emptyList(),
            customResolvers = listOf(laterExactResolver),
            excludedPackageNames = emptyList()
        )

        val plan = DnsBackupMergePlanner.plan(
            DnsBackupSnapshot(
                domainRules = emptyList(),
                dnsServers = listOf(earlierNameCollision, laterExactResolver),
                bypassedApps = emptyList()
            ),
            payload
        )

        assertEquals(0, plan.counts.customResolvers.duplicates)
        assertEquals(1, plan.counts.customResolvers.conflicts)
    }

    @Test
    fun earliestPrimaryCollisionWinsOverLaterExactResolver() {
        val earlierPrimaryCollision = resolver("Other", "192.0.2.1")
        val laterExactResolver = resolver("Shared", "192.0.2.1")
        val payload = DnsBackupPayload(
            domainRules = emptyList(),
            customResolvers = listOf(laterExactResolver),
            excludedPackageNames = emptyList()
        )

        val plan = DnsBackupMergePlanner.plan(
            DnsBackupSnapshot(
                domainRules = emptyList(),
                dnsServers = listOf(earlierPrimaryCollision, laterExactResolver),
                bypassedApps = emptyList()
            ),
            payload
        )

        assertEquals(0, plan.counts.customResolvers.duplicates)
        assertEquals(1, plan.counts.customResolvers.conflicts)
    }

    private fun resolver(name: String, primaryIp: String) = DnsServer(
        name = name,
        primaryIp = primaryIp,
        secondaryIp = null,
        isCustom = true
    )
}
