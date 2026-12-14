package io.github.xiangwang2000.dnsshield.blocking

import android.os.Debug
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.github.xiangwang2000.dnsshield.service.DnsMessageValidator
import io.github.xiangwang2000.dnsshield.service.DnsQueryParseResult
import java.io.ByteArrayOutputStream
import org.junit.Test
import org.junit.runner.RunWith

/** Query packets, lookup inputs and the rule index are prepared outside timed sections. */
@RunWith(AndroidJUnit4::class)
class UserRuleLookupInstrumentedBenchmarkTest {
    @Test
    fun measureCanonicalQueries() {
        val rules = (0 until 256).flatMap { index ->
            listOf(
                UserDomainRule("d$index.example", DomainRuleAction.BLOCK, true),
                UserDomainRule("mail.d$index.example", DomainRuleAction.ALLOW, false)
            )
        }
        val matcher = UserDomainRuleMatcher(rules)
        val cases = (0 until 256).flatMap { index ->
            listOf(
                "mail.d$index.example" to DomainRuleAction.ALLOW,
                "cdn.d$index.example" to DomainRuleAction.BLOCK,
                "_sip._tcp.d$index.example" to DomainRuleAction.BLOCK,
                "cdn.other$index.example" to null
            )
        }
        val rounds = 8
        fun <T, E> measure(stage: String, inputs: List<Pair<T, E>>, operation: (T, E) -> Boolean) {
            val count = rounds * inputs.size
            repeat(12) { sample ->
                val bytes = Debug.getRuntimeStat("art.gc.bytes-allocated")?.toLongOrNull()
                val cpu = Debug.threadCpuTimeNanos()
                val start = System.nanoTime()
                repeat(rounds) {
                    for ((input, expected) in inputs) check(operation(input, expected)) { stage }
                }
                val elapsed = System.nanoTime() - start
                val cpuElapsed = Debug.threadCpuTimeNanos() - cpu
                val allocated = Debug.getRuntimeStat("art.gc.bytes-allocated")?.toLongOrNull()
                if (sample >= 3) {
                    val delta = if (bytes != null && allocated != null) allocated - bytes else null
                    println("RULE_LOOKUP stage=$stage n=$count wallNs=$elapsed cpuNs=$cpuElapsed processBytes=$delta")
                }
            }
        }
        measure("normalize", cases) { domain, _ -> DomainNameNormalizer.normalizeQuery(domain) == domain }
        measure("lookup", cases) { domain, expected -> matcher.decisionFor(domain) == expected }

        val packets = cases.map { (domain, _) ->
            val packet = ByteArrayOutputStream()
            packet.write(byteArrayOf(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            for (label in domain.split('.')) {
                packet.write(label.length)
                packet.write(label.toByteArray(Charsets.US_ASCII))
            }
            packet.write(byteArrayOf(0, 0, 1, 0, 1))
            packet.toByteArray() to domain
        }
        measure("parse", packets) { packet, domain ->
            val parsed = DnsMessageValidator.parseQuery(packet)
            parsed is DnsQueryParseResult.Valid && parsed.query.question.domainName == domain
        }
    }
}
