package io.github.xiangwang2000.dnsshield.data

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class DnsResolverIndexTest {
    @Test
    fun backupCollisionUsesTheEarliestNameOrPrimaryMatch() {
        val firstByPrimary = DnsServer(name = "Other", primaryIp = "192.0.2.1", secondaryIp = null)
        val laterByName = DnsServer(name = "Shared", primaryIp = "192.0.2.2", secondaryIp = null)
        val index = DnsResolverIndex(listOf(firstByPrimary, laterByName))

        assertSame(
            firstByPrimary,
            index.findBackupCollision(DnsServer(name = "shared", primaryIp = "192.0.2.1", secondaryIp = null))
        )
    }

    @Test
    fun nameKeysMatchStringIgnoreCaseWithoutLocaleExpansion() {
        val index = DnsResolverIndex(
            listOf(DnsServer(name = "ıstanbul", primaryIp = "192.0.2.1", secondaryIp = null))
        )

        listOf("ISTANBUL", "İSTANBUL", "ıstanbul", "Istanbul", "ıstanbulx").forEach { candidate ->
            assertEquals("ıstanbul".equals(candidate, ignoreCase = true), index.hasName(candidate))
        }
    }

    @Test
    fun supplementaryCaseMatchesStringIgnoreCaseSemantics() {
        val upperDeseret = String(Character.toChars(0x10400))
        val lowerDeseret = String(Character.toChars(0x10428))
        val index = DnsResolverIndex(
            listOf(DnsServer(name = upperDeseret, primaryIp = "192.0.2.1", secondaryIp = null))
        )

        assertEquals(upperDeseret.equals(lowerDeseret, ignoreCase = true), index.hasName(lowerDeseret))
    }

    @Test
    fun addressLookupsShareNumericNormalizationAndTreatBlankSecondaryAsAbsent() {
        val index = DnsResolverIndex(
            listOf(
                DnsServer(
                    name = "Resolver",
                    primaryIp = "2001:0DB8:0:0:0:0:0:1",
                    secondaryIp = " 192.000.002.002 "
                )
            )
        )

        assertTrue(index.hasAddress("2001:db8::1", "192.0.2.2"))
        assertTrue(index.hasPrimary("2001:db8::1"))
        assertFalse(index.hasAddress("2001:db8::1", null))
        assertFalse(index.hasAddress("2001:db8::1", ""))
    }
}
