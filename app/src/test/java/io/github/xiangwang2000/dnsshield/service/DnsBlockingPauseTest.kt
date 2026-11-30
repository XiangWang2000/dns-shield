package io.github.xiangwang2000.dnsshield.service

import io.github.xiangwang2000.dnsshield.blocking.CompiledBlocklistStatus
import io.github.xiangwang2000.dnsshield.blocking.DomainMatcher
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyAssembly
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class DnsBlockingPauseTest {
    @Test
    fun expiresAtFiveElapsedMinutes() {
        val pause = DnsBlockingPause(startedAtElapsedRealtimeMillis = 12_000)

        assertEquals(312_000L, pause.untilElapsedRealtimeMillis)
        assertTrue(pause.isActiveAt(311_999))
        assertFalse(pause.isActiveAt(312_000))
    }

    @Test
    fun eachPauseUsesItsOwnUnfilteredDnsCacheKey() {
        val first = DnsBlockingPause(startedAtElapsedRealtimeMillis = 12_000)
        val second = DnsBlockingPause(startedAtElapsedRealtimeMillis = 12_000)
        val payload = byteArrayOf(1, 2, 3)
        val configuredPolicy = DomainPolicyAssembly(
            matcher = DomainMatcher { it == "ads.example" },
            compiledBlocklistStatus = CompiledBlocklistStatus.NotConfigured
        )

        assertFalse(first.policy.matcher.shouldBlock("ads.example"))
        assertTrue(configuredPolicy.matcher.shouldBlock("ads.example"))
        val configuredKey = DnsVpnService.Companion.DnsQueryKey(payload, 1, 0, configuredPolicy)
        val firstKey = DnsVpnService.Companion.DnsQueryKey(payload, 1, 0, first.policy)
        val secondKey = DnsVpnService.Companion.DnsQueryKey(payload, 1, 0, second.policy)
        assertNotEquals(configuredKey, firstKey)
        assertNotEquals(firstKey, secondKey)
        assertEquals(firstKey, firstKey.copyForStorage())
    }
}
