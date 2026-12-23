package io.github.xiangwang2000.dnsshield.service

import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyAssembler
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyAssembly
import io.github.xiangwang2000.dnsshield.data.DnsServer
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DnsStateSnapshotSessionTest {
    @Test
    fun snapshotMatchesOnlyTheActiveRunningSessionGeneration() {
        val policyAssembly = DomainPolicyAssembler.assemble()
        val snapshot = DnsStateSnapshot(
            server = DnsServer(name = "test", primaryIp = "127.0.0.1", secondaryIp = null),
            dohEndpoints = emptyList(),
            udpEndpoints = emptyList(),
            udpPrimaryBackoff = UdpPrimaryBackoff(),
            resolverGeneration = 2,
            underlyingNetworkGeneration = 7L,
            systemDnsNetwork = null,
            policyAssembly = policyAssembly,
            sessionGeneration = 4L
        )

        fun matches(
            activeServiceIsCurrent: Boolean = true,
            lifecycleState: VpnLifecycleState = VpnLifecycleState.RUNNING,
            sessionGeneration: Long = snapshot.sessionGeneration,
            currentPolicyAssembly: DomainPolicyAssembly = policyAssembly
        ) = snapshot.matchesCurrentSession(
            activeServiceIsCurrent = activeServiceIsCurrent,
            lifecycleState = lifecycleState,
            currentSessionGeneration = sessionGeneration,
            currentResolverGeneration = snapshot.resolverGeneration,
            currentUnderlyingNetworkGeneration = snapshot.underlyingNetworkGeneration,
            currentPolicyAssembly = { currentPolicyAssembly }
        )

        assertTrue(matches())
        assertFalse(matches(lifecycleState = VpnLifecycleState.STOPPED))
        assertFalse(matches(activeServiceIsCurrent = false))
        assertFalse(matches(sessionGeneration = snapshot.sessionGeneration + 1L))
        assertFalse(matches(currentPolicyAssembly = DomainPolicyAssembler.assemble()))
    }
}
