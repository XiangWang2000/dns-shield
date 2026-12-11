package io.github.xiangwang2000.dnsshield.service

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DnsVpnAddressesTest {
    @Test
    fun ordinaryPrivateIpv4SubnetsDoNotOverlapTheVirtualEndpoints() {
        val lanPrefix = byteArrayOf(10, 0, 0, 0)
        assertFalse(
            DnsVpnAddresses.conflictsWithIpv4PrefixOrGateway(lanPrefix, 8),
            "A LAN advertising 10.0.0.0/8 can use DNS Shield"
        )
        assertFalse(DnsVpnAddresses.conflictsWithIpv4PrefixOrGateway(lanPrefix, 24))
        assertFalse(DnsVpnAddresses.conflictsWithIpv4PrefixOrGateway(lanPrefix, 0, byteArrayOf(10, 0, 0, 1)))
    }

    @Test
    fun detectsIpv4AddressAndRoutePrefixConflicts() {
        fun addressBytes(value: String) = requireNotNull(IpAddressLiteral.parse(value)).toInetAddress().address
        fun conflicts(networkAddress: String, prefix: Int, gateway: String? = null) =
            DnsVpnAddresses.conflictsWithIpv4PrefixOrGateway(
                addressBytes(networkAddress),
                prefix,
                gateway?.let { addressBytes(it) }
            )

        assertTrue(conflicts("198.19.0.0", 24))
        assertFalse(conflicts("198.18.0.0", 16))
        assertTrue(conflicts(DnsVpnAddresses.IPV4_DNS, 32))
        assertTrue(conflicts("192.168.1.0", 24, DnsVpnAddresses.IPV4_CLIENT))
        assertTrue(conflicts("0.0.0.0", 0, DnsVpnAddresses.IPV4_DNS))
        assertFalse(conflicts("0.0.0.0", 0, "192.168.1.1"))
        assertFalse(conflicts("192.168.1.0", 24, "192.168.1.1"))
    }

    @Test
    fun checksIpv4OnlyOnTheCurrentUnderlyingNetwork() {
        val conflictingAddress = byteArrayOf(198.toByte(), 19, 0, 10)
        val changedNetwork = 2L

        fun conflictWhenSelected(selected: Long?, physicalDefault: Long? = null): VpnAddressConflict? =
            classifyVpnAddressConflict(
                changedNetwork,
                selected,
                overlapsIpv6 = { false },
                overlapsIpv4 = { DnsVpnAddresses.conflictsWithIpv4PrefixOrGateway(conflictingAddress, 24) },
                resolvePhysicalDefaultId = { physicalDefault }
            )

        assertNull(conflictWhenSelected(null))
        assertNull(conflictWhenSelected(null, physicalDefault = 1L))
        assertEquals(VpnAddressConflict.IPV4, conflictWhenSelected(null, physicalDefault = changedNetwork))
        assertEquals(VpnAddressConflict.IPV4, conflictWhenSelected(changedNetwork))
        assertNull(conflictWhenSelected(1L, physicalDefault = changedNetwork))
    }

    @Test
    fun stillChecksIpv6OnASecondaryNetwork() {
        val address = requireNotNull(IpAddressLiteral.parse(DnsVpnAddresses.IPV6_DNS)).toInetAddress().address
        assertEquals(
            VpnAddressConflict.IPV6,
            classifyVpnAddressConflict(
                2L,
                selectedIpv4NetworkId = 1L,
                overlapsIpv6 = { DnsVpnAddresses.overlapsIpv6Prefix(address, 64) },
                overlapsIpv4 = { error("IPv4 overlap should only be inspected on the selected network") }
            )
        )
    }

    @Test
    fun detectsOnlyPrefixesContainingAVirtualEndpoint() {
        fun overlaps(address: String, prefix: Int) = DnsVpnAddresses.overlapsIpv6Prefix(
            requireNotNull(IpAddressLiteral.parse(address)).toInetAddress().address, prefix
        )
        assertTrue(overlaps("fd29:1a5d:7c0d::abcd", 64))
        assertTrue(overlaps(DnsVpnAddresses.IPV6_DNS, 128))
        assertTrue(overlaps(DnsVpnAddresses.IPV6_CLIENT, 128))
        assertFalse(overlaps("fd29:1a5d:7c0d::3", 128))
        assertTrue(overlaps("fd29:1a5d:7c0d::3", 127))
        assertFalse(overlaps("fd29:1a5d:7c0d::4", 126))
        assertTrue(overlaps("fd29:1a5d:7c0d::4", 125))
        assertFalse(overlaps("fd29:1a5d:7c0e::1", 64))
        assertFalse(overlaps("2001:db8::1", 32))
        assertTrue(overlaps("2001:db8::1", 0))
    }
}
