package io.github.xiangwang2000.dnsshield.service

import android.util.LruCache
import io.github.xiangwang2000.dnsshield.blocking.DomainPolicyAssembly

// In-memory DNS cache with hash-cached query keys and parsed response TTLs.
// The query payload is owned by the request coroutine and must not be mutated after use here.
internal class DnsQueryKey(
    bytes: ByteArray,
    private val resolverGeneration: Int,
    private val underlyingNetworkGeneration: Long,
    private val policyAssembly: DomainPolicyAssembly
) {
    private val bytes = bytes
    private val cachedHashCode = calculateHashCode()
    internal val byteCount: Int
        get() = bytes.size

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DnsQueryKey) return false
        if (resolverGeneration != other.resolverGeneration) return false
        if (underlyingNetworkGeneration != other.underlyingNetworkGeneration) return false
        if (policyAssembly !== other.policyAssembly) return false
        if (bytes.size != other.bytes.size) return false
        for (i in 2 until bytes.size) {
            if (bytes[i] != other.bytes[i]) return false
        }
        return true
    }

    override fun hashCode(): Int = cachedHashCode

    private fun calculateHashCode(): Int {
        var result = 31 * resolverGeneration + underlyingNetworkGeneration.hashCode()
        result = 31 * result + System.identityHashCode(policyAssembly)
        for (i in 2 until bytes.size) {
            result = 31 * result + bytes[i]
        }
        return result
    }

    fun copyForStorage() = DnsQueryKey(
        bytes = bytes.copyOf(),
        resolverGeneration = resolverGeneration,
        underlyingNetworkGeneration = underlyingNetworkGeneration,
        policyAssembly = policyAssembly
    )
}

private const val DNS_CACHE_WEIGHT_BUDGET_BYTES = 2_048_000

internal class DnsAnswerCache : LruCache<DnsQueryKey, DnsResponseCacheEntry>(DNS_CACHE_WEIGHT_BUDGET_BYTES) {
    override fun sizeOf(key: DnsQueryKey, value: DnsResponseCacheEntry): Int =
        value.estimatedCacheWeightBytes(key.byteCount)

    fun lookup(key: DnsQueryKey, packet: DnsClientQuery): ByteArray? {
        if (key.byteCount < 2) return null
        val record = get(key) ?: return null
        val response = when (packet) {
            is ParsedIpv4UdpDnsQuery -> record.responseForUdp(packet.query, DnsResponsePacketBuilder.IPV4_HEADER_BYTES)
            is ParsedIpv6UdpDnsQuery -> record.responseForUdp(packet.query, DnsIpv6ResponsePacketBuilder.IPV6_HEADER_BYTES)
            else -> record.responseAtCurrentTime(packet.query.transactionId)
        }
        if (response == null) {
            // LruCache already synchronizes map access; only guard against deleting a fresh entry.
            synchronized(this) {
                if (get(key) === record) remove(key)
            }
        }
        return response
    }

    fun store(key: DnsQueryKey, entry: DnsResponseCacheEntry) {
        // Copy the mutable request wire before entering the cache's internal lock.
        put(key.copyForStorage(), entry)
    }

    fun clear() = evictAll()
}
