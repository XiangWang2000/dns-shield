package io.github.xiangwang2000.dnsshield.blocking

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DomainNameNormalizerInstrumentedTest {
    @Test
    fun normalizesUnicodeBeforeListDeduplicationAndNumericIpRejection() {
        val source = "BÜCHER.Example.\n127.0.0.1 bücher.example\n１２７.０.０.１\n"
        assertEquals("127.0.0.1", DomainNameNormalizer.normalize("１２７.０.０.１"))
        val preview = LocalBlocklistParser.parse(source.byteInputStream())
        assertEquals(setOf("xn--bcher-kva.example"), preview.domains)
        assertEquals(1, preview.duplicates)
        assertEquals(1, preview.skipped)
    }

    @Test
    fun unicodeAndPunycodeRulesShareTheSameScope() {
        val valid = UserDomainRuleValidator.validate(
            "  SHOP.BÜCHER.example. ", DomainRuleAction.ALLOW, true, RegistrableDomainResolver { it }
        ) as UserDomainRuleValidation.Valid
        assertEquals("shop.xn--bcher-kva.example", valid.rule.domain)
        val matcher = UserDomainRuleMatcher(listOf(
            UserDomainRule("BÜCHER.example.", DomainRuleAction.ALLOW, true),
            UserDomainRule("xn--bcher-kva.example", DomainRuleAction.BLOCK, true)
        ))
        assertEquals(DomainRuleAction.BLOCK, matcher.decisionFor("child.bücher.example"))
    }

    @Test
    fun appliesNontransitionalUts46WithStd3ForUserRules() {
        assertEquals("xn--strae-oqa.de", DomainNameNormalizer.normalize("straße.de"))
        assertEquals("xn--3xa.gr", DomainNameNormalizer.normalize("ς.gr"))
        assertEquals("xn--bcher-kva.example", DomainNameNormalizer.normalize("BÜCHER。Example."))
        assertEquals("xn--bcher-kva.example", DomainNameNormalizer.normalizeQuery("BÜCHER。Example."))
        assertNull(DomainNameNormalizer.normalize("bad_name.example"))
        assertNull(DomainNameNormalizer.normalize("bücher_bad.example"))
        assertEquals("_sip._tcp.example.com", DomainNameNormalizer.normalizeQuery("_SIP._TCP.Example.COM."))
    }
}
