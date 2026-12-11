package io.github.xiangwang2000.dnsshield.service

/** Local-only DNS endpoints; only these host routes are captured by the VPN. */
internal object DnsVpnAddresses {
    // Use an address pair in the benchmarking range to avoid common private LAN prefixes.
    const val IPV4_CLIENT = "198.19.0.2"
    const val IPV4_DNS = "198.19.0.1"
    const val IPV6_CLIENT = "fd29:1a5d:7c0d::2"
    const val IPV6_DNS = "fd29:1a5d:7c0d::1"
    private val ipv4Endpoints by lazy {
        listOf(IPV4_DNS, IPV4_CLIENT).map { requireNotNull(IpAddressLiteral.parse(it)).toInetAddress().address }
    }
    private val ipv6Endpoints by lazy {
        listOf(IPV6_DNS, IPV6_CLIENT).map { requireNotNull(IpAddressLiteral.parse(it)).toInetAddress().address }
    }

    fun conflictsWithIpv4PrefixOrGateway(
        address: ByteArray,
        prefixLength: Int,
        gatewayAddress: ByteArray? = null
    ): Boolean {
        require(address.size == 4 && prefixLength in 0..32)
        return gatewayAddress?.let(::isIpv4Endpoint) == true ||
            (prefixLength > 0 && overlapsPrefix(ipv4Endpoints, address, prefixLength))
    }

    private fun isIpv4Endpoint(address: ByteArray): Boolean =
        address.size == 4 && ipv4Endpoints.any { it.contentEquals(address) }

    fun overlapsIpv6Prefix(address: ByteArray, prefixLength: Int): Boolean {
        require(address.size == 16 && prefixLength in 0..128)
        return overlapsPrefix(ipv6Endpoints, address, prefixLength)
    }

    private fun overlapsPrefix(endpoints: List<ByteArray>, address: ByteArray, prefixLength: Int): Boolean {
        val wholeBytes = prefixLength / 8
        val remainingBits = prefixLength % 8
        return endpoints.any { endpoint ->
            (0 until wholeBytes).all { endpoint[it] == address[it] } &&
                (remainingBits == 0 ||
                    ((endpoint[wholeBytes].toInt() xor address[wholeBytes].toInt()) and
                        (0xFF shl (8 - remainingBits))) == 0)
        }
    }
}
