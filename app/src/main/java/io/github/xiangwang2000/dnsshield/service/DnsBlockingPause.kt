package io.github.xiangwang2000.dnsshield.service

import io.github.xiangwang2000.dnsshield.blocking.CompiledBlocklistStatus
import io.github.xiangwang2000.dnsshield.blocking.DomainMatcher
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyAssembly

/** A temporary policy with its own identity for DNS answers and coalesced queries. */
internal class DnsBlockingPause(startedAtElapsedRealtimeMillis: Long) {
    val untilElapsedRealtimeMillis = startedAtElapsedRealtimeMillis + 5 * 60_000L
    val policy = DomainPolicyAssembly(
        matcher = DomainMatcher { false },
        compiledBlocklistStatus = CompiledBlocklistStatus.NotConfigured
    )

    fun isActiveAt(elapsedRealtimeMillis: Long): Boolean =
        elapsedRealtimeMillis < untilElapsedRealtimeMillis
}
