package io.github.xiangwang2000.dnsshield.data

import io.github.xiangwang2000.dnsshield.service.IpAddressLiteral
import java.util.TreeMap

/** Indexed resolver lookups that preserve the first matching row in the original order. */
internal class DnsResolverIndex(servers: Iterable<DnsServer> = emptyList()) {
    private data class Entry(val server: DnsServer, val order: Int)

    private data class AddressKey(val primaryIp: String, val secondaryIp: String?)

    private val byName = TreeMap<String, Entry>(String.CASE_INSENSITIVE_ORDER)
    private val byPrimaryIp = HashMap<String, Entry>()
    private val addresses = HashSet<AddressKey>()
    private var nextOrder = 0

    init {
        servers.forEach(::add)
    }

    fun add(server: DnsServer) {
        val entry = Entry(server, nextOrder++)
        if (server.name !in byName) byName[server.name] = entry

        val primaryIp = normalizedResolverIp(server.primaryIp).orEmpty()
        if (primaryIp !in byPrimaryIp) byPrimaryIp[primaryIp] = entry
        addresses += AddressKey(primaryIp, normalizedResolverIp(server.secondaryIp))
    }

    fun findBackupCollision(server: DnsServer): DnsServer? {
        val byMatchingName = byName[server.name]
        val byMatchingPrimaryIp = byPrimaryIp[normalizedResolverIp(server.primaryIp).orEmpty()]
        return when {
            byMatchingName == null -> byMatchingPrimaryIp?.server
            byMatchingPrimaryIp == null -> byMatchingName.server
            byMatchingName.order <= byMatchingPrimaryIp.order -> byMatchingName.server
            else -> byMatchingPrimaryIp.server
        }
    }

    fun hasName(name: String): Boolean = name in byName

    fun hasPrimary(primaryIp: String): Boolean =
        normalizedResolverIp(primaryIp).orEmpty() in byPrimaryIp

    fun hasAddress(primaryIp: String, secondaryIp: String?): Boolean =
        AddressKey(normalizedResolverIp(primaryIp).orEmpty(), normalizedResolverIp(secondaryIp)) in addresses
}

/** Matches the resolver UI's trimming and numeric-IP normalization, retaining invalid stored values. */
internal fun normalizedResolverIp(value: String?): String? {
    val trimmed = value?.trim()?.takeIf(String::isNotEmpty) ?: return null
    return IpAddressLiteral.parse(trimmed)?.normalized ?: trimmed
}
