package io.github.xiangwang2000.dnsshield.blocking

import android.os.Debug
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Test
import org.junit.runner.RunWith

/** Device comparison using verified bundled assets and repeatable allow/block cases. */
@RunWith(AndroidJUnit4::class)
class DomainPolicyCostInstrumentedTest {
    @Test
    fun measurePolicy() {
        val assets = InstrumentationRegistry.getInstrumentation().targetContext.assets
        val list = ProductionBlocklistAssetLoader.fromAssets(assets).load()
        val start = System.nanoTime()
        val resolver = PublicSuffixAssetLoader.fromAssets(assets).load()
        println("POLICY_LOAD ns=" + (System.nanoTime() - start))
        val rules = (0 until 256).flatMap { i ->
            listOf(
                UserDomainRule("d$i.example", DomainRuleAction.BLOCK, true),
                UserDomainRule("mail.d$i.example", DomainRuleAction.ALLOW, false)
            )
        }
        val matcher = DomainPolicyAssembler.assemble(
            compiledBlocklistProvider = { list },
            userRules = rules,
            registrableDomainResolverProvider = { resolver }
        ).matcher

        val cases = (0 until 256).flatMap { i ->
            listOf(
                "app-measurement.com" to DomainPolicyDecision.LIST_BLOCK,
                "cdn$i.app-measurement.com" to DomainPolicyDecision.LIST_BLOCK,
                "cdn$i.example.invalid" to DomainPolicyDecision.DEFAULT_ALLOW,
                "host$i.example.co.uk" to DomainPolicyDecision.DEFAULT_ALLOW,
                "_sip._tcp.d$i.example" to DomainPolicyDecision.USER_BLOCK,
                "mail.d$i.example" to DomainPolicyDecision.USER_ALLOW
            )
        }
        val suffixes = (0 until 256).flatMap { i ->
            listOf(
                "cdn$i.example.co.uk" to "example.co.uk",
                "host$i.tenant.blogspot.com" to "tenant.blogspot.com",
                "cdn$i.www.ck" to "www.ck",
                "host$i.example.invalid" to "example.invalid"
            )
        }
        measure("psl", suffixes) { resolver.registrableDomain(it) }
        measure("policy", cases) { matcher.decisionFor(it) }
    }

    private inline fun <T> measure(stage: String, cases: List<Pair<String, T>>, lookup: (String) -> T?) {
        val rounds = 4
        repeat(12) { sample ->
            val bytes = Debug.getRuntimeStat("art.gc.bytes-allocated")?.toLongOrNull()
            val cpu = Debug.threadCpuTimeNanos()
            val start = System.nanoTime()
            repeat(rounds) {
                for ((domain, expected) in cases) check(lookup(domain) == expected) { "$stage $domain" }
            }
            val elapsed = System.nanoTime() - start
            val time = Debug.threadCpuTimeNanos() - cpu
            val after = Debug.getRuntimeStat("art.gc.bytes-allocated")?.toLongOrNull()
            if (sample >= 3) {
                val delta = if (bytes == null || after == null) null else after - bytes
                println("POLICY_COST stage=$stage n=${rounds * cases.size} wallNs=$elapsed cpuNs=$time processBytes=$delta")
            }
        }
    }
}
