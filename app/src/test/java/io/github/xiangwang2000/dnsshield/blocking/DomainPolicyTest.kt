package io.github.xiangwang2000.dnsshield.blocking

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DomainPolicyTest {
    @Test
    fun userAllowRuleTakesPrecedenceOverEveryBlocker() {
        var blockerCalls = 0
        val alwaysBlocks = DomainMatcher {
            blockerCalls++
            true
        }
        val matcher = CompositeDomainMatcher(
            blockers = listOf(alwaysBlocks, alwaysBlocks),
            userRules = UserDomainRuleMatcher(
                listOf(UserDomainRule("safe.example", DomainRuleAction.ALLOW, includeSubdomains = false))
            )
        )

        assertFalse(matcher.shouldBlock(" SAFE.EXAMPLE "))
        assertEquals(0, blockerCalls)
    }

    @Test
    fun exactUserAllowRuleDoesNotPermitSubdomainsOrLookalikes() {
        val matcher = CompositeDomainMatcher(
            blockers = listOf(DomainMatcher { true }),
            userRules = UserDomainRuleMatcher(
                listOf(UserDomainRule("example.com", DomainRuleAction.ALLOW, includeSubdomains = false))
            )
        )

        assertFalse(matcher.shouldBlock("example.com"))
        assertTrue(matcher.shouldBlock("sub.example.com"))
        assertTrue(matcher.shouldBlock("lookalike-example.com"))
    }

    @Test
    fun blockersRunInOrderAndShortCircuitOnFirstBlock() {
        val calls = mutableListOf<String>()
        val matcher = CompositeDomainMatcher(
            blockers = listOf(
                DomainMatcher {
                    calls += "first"
                    false
                },
                DomainMatcher {
                    calls += "second"
                    true
                },
                DomainMatcher {
                    calls += "third"
                    true
                }
            )
        )

        assertTrue(matcher.shouldBlock("ads.example"))
        assertEquals(listOf("first", "second"), calls)
    }

    @Test
    fun returnsAllowedWhenNoBlockerMatches() {
        val matcher = CompositeDomainMatcher(
            blockers = listOf(DomainMatcher { false }, DomainMatcher { false })
        )

        assertFalse(matcher.shouldBlock("example.com"))
    }

    @Test
    fun ignoresBlankAndUnknownWithoutCallingBlockers() {
        var blockerCalls = 0
        val matcher = CompositeDomainMatcher(
            blockers = listOf(DomainMatcher {
                blockerCalls++
                true
            })
        )

        assertFalse(matcher.shouldBlock(""))
        assertFalse(matcher.shouldBlock(" Unknown "))
        assertEquals(0, blockerCalls)
    }

    @Test
    fun snapshotsMutableInputsAtConstruction() {
        val blockers = mutableListOf<DomainMatcher>(DomainMatcher { false })
        val matcher = CompositeDomainMatcher(
            blockers = blockers
        )

        blockers += DomainMatcher { true }

        assertFalse(matcher.shouldBlock("later.example"))
    }
}
