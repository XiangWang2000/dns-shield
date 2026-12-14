package io.github.xiangwang2000.dnsshield.blocking

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class UserDomainRulePolicyTest {
    @Test
    fun userAllowRuleOverridesBuiltInBlockAtItsConfiguredScope() {
        val assembly = DomainPolicyAssembler.assemble(
            userRules = listOf(
                UserDomainRule("doubleclick.net", DomainRuleAction.ALLOW, includeSubdomains = false)
            )
        )

        assertFalse(assembly.matcher.shouldBlock("doubleclick.net"))
        assertTrue(assembly.matcher.shouldBlock("ads.doubleclick.net"))
    }

    @Test
    fun moreSpecificUserRuleOverridesBroaderRuleAndProtectionLists() {
        val assembly = DomainPolicyAssembler.assemble(
            userRules = listOf(
                UserDomainRule("example.com", DomainRuleAction.ALLOW, includeSubdomains = true),
                UserDomainRule("tracker.example.com", DomainRuleAction.BLOCK, includeSubdomains = false)
            )
        )

        assertFalse(assembly.matcher.shouldBlock("ads.example.com"))
        assertTrue(assembly.matcher.shouldBlock("tracker.example.com"))
        assertFalse(assembly.matcher.shouldBlock("lookalike-example.com"))
    }

    @Test
    fun userBlockRuleOverridesDefaultPolicyAndAppliesOnlyWithinItsScope() {
        val assembly = DomainPolicyAssembler.assemble(
            userRules = listOf(
                UserDomainRule("custom.example", DomainRuleAction.BLOCK, includeSubdomains = true)
            )
        )

        assertTrue(assembly.matcher.shouldBlock("custom.example"))
        assertTrue(assembly.matcher.shouldBlock("api.custom.example"))
        assertFalse(assembly.matcher.shouldBlock("custom-example"))
    }

    @Test
    fun serviceLabelsRespectParentRulesAndExactScope() {
        val policy = DomainPolicyAssembler.assemble(
            userRules = listOf(
                UserDomainRule("example.com", DomainRuleAction.BLOCK, includeSubdomains = true),
                UserDomainRule("ads.example.com", DomainRuleAction.ALLOW, includeSubdomains = true),
                UserDomainRule("exact.net", DomainRuleAction.BLOCK, includeSubdomains = false)
            )
        ).matcher

        assertTrue(policy.shouldBlock("_dmarc.example.com"))
        assertTrue(policy.shouldBlock("_sip._tcp.example.com"))
        assertFalse(policy.shouldBlock("_SIP._TCP.ads.example.com."))
        assertFalse(policy.shouldBlock("_sip._tcp.exact.net"))
        assertFalse(policy.shouldBlock("_sip._tcp.lookalike-example.com"))
        assertFalse(policy.shouldBlock("_sip..example.com"))
        assertFalse(policy.shouldBlock("_sip:443.example.com"))
        assertFalse(policy.shouldBlock("_sip.-bad.example.com"))
    }

    @Test
    fun policyDecisionKeepsTheSourceAndHonorsRulePrecedence() {
        val consulted = mutableListOf<String>()
        val policy = ReloadableDomainPolicy(DomainPolicyAssembler.assemble(
            userRules = listOf(
                UserDomainRule("example.com", DomainRuleAction.BLOCK, true),
                UserDomainRule("cdn.example.com", DomainRuleAction.ALLOW, false)
            ),
            builtInMatcher = DomainMatcher {
                consulted.add(it)
                it == "ads.test"
            }
        ))
        assertEquals(DomainPolicyDecision.USER_ALLOW, policy.decisionFor("cdn.example.com"))
        assertEquals(DomainPolicyDecision.USER_BLOCK, policy.decisionFor("_sip.cdn.example.com"))
        assertEquals(DomainPolicyDecision.DEFAULT_ALLOW, policy.decisionFor("Unknown"))
        assertEquals(DomainPolicyDecision.DEFAULT_ALLOW, policy.decisionFor(" "))
        assertEquals(DomainPolicyDecision.LIST_BLOCK, policy.decisionFor("ads.test"))
        assertEquals(DomainPolicyDecision.DEFAULT_ALLOW, policy.decisionFor("safe.test"))
        assertEquals(listOf("ads.test", "safe.test"), consulted)
    }

    @Test
    fun replacementSnapshotPublishesAfterTheInvalidationCallback() {
        val initial = DomainPolicyAssembler.assemble(
            userRules = listOf(
                UserDomainRule("ads.doubleclick.net", DomainRuleAction.ALLOW, includeSubdomains = false)
            )
        )
        val replacement = DomainPolicyAssembler.assemble(
            userRules = listOf(
                UserDomainRule("ads.doubleclick.net", DomainRuleAction.BLOCK, includeSubdomains = false)
            )
        )
        val policy = ReloadableDomainPolicy(initial)
        var invalidationRan = false

        policy.install(replacement) {
            invalidationRan = true
            assertSame(initial, policy.snapshot())
            assertFalse(policy.shouldBlock("ads.doubleclick.net"))
        }

        assertTrue(invalidationRan)
        assertSame(replacement, policy.snapshot())
        assertTrue(policy.shouldBlock("ads.doubleclick.net"))
    }
}
