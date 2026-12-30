package io.github.xiangwang2000.dnsshield.service

import android.content.Intent
import android.os.Bundle
import androidx.core.content.ContextCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.xiangwang2000.dnsshield.BuildConfig
import io.github.xiangwang2000.dnsshield.blocking.LocalBlocklistParser
import io.github.xiangwang2000.dnsshield.data.AppDatabase
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class LocalBlocklistStartupInstrumentedBenchmarkTest {
    @Test fun policyReadsAndFirstBlockedReplyAtCapacity() = runBlocking {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        check(BuildConfig.VPN_TUNNEL_DEVICE_TEST && context.packageName.endsWith(".vpntunneltest"))
        ensureVpnTunnelConsent(context)
        assertEquals(VpnLifecycleState.STOPPED, DnsVpnService.lifecycleStateFlow.value)
        val dao = AppDatabase.getDatabase(context).localBlocklistDao()
        assertEquals("Use an empty VPN tunnel installation", 0, dao.countStoredDomains())
        val limit = LocalBlocklistParser.MAX_DOMAINS
        val name = "local-$limit.example.test"
        val fixture = VpnTunnelFakeUpstreamFixture(context)
        var listId: Long? = null
        var started = false
        var failure: Throwable? = null
        try {
            fixture.install()
            val loader = VpnDomainPolicyLoader(context, DnsVpnService.testHooks)
            val baseline = loader.load(StartupLocalBlocklists())
            assertFalse("Target must be allowed before import", baseline.assembly.matcher.shouldBlock(name))
            val id = dao.importList("startup", (1..limit).mapTo(HashSet()) { "local-$it.example.test" })
            listId = id
            suspend fun pair(reuse: Boolean): Long {
                val lists = StartupLocalBlocklists()
                val start = System.nanoTime()
                val before = loader.load(lists)
                val after = loader.load(if (reuse) lists else StartupLocalBlocklists())
                val elapsed = (System.nanoTime() - start) / 1_000
                for (snapshot in listOf(before, after)) {
                    assertEquals(listOf(id), snapshot.enabledLocalBlocklistIds)
                    assertTrue(snapshot.assembly.matcher.shouldBlock(name))
                    assertFalse(snapshot.assembly.matcher.shouldBlock("child.$name"))
                }
                return elapsed
            }
            pair(false)
            val reads = "ABBABAAB".map { "$it=${pair(it == 'B')}" }
            val start = System.nanoTime()
            started = true
            ContextCompat.startForegroundService(
                context, Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START)
            )
            waitForVpnTunnelLifecycle(VpnLifecycleState.RUNNING, 20_000L)
            awaitVpnTunnelRcode(name, 3)
            val first = (System.nanoTime() - start) / 1_000
            assertEquals(0, fixture.upstream.count(name))
            instrumentation.sendStatus(2, Bundle().apply {
                putString("DNS_SHIELD_LOCAL_START", "pair_us=$reads start_to_block_us=$first")
            })
        } catch (error: Throwable) {
            failure = error
            throw error
        } finally {
            fixture.cleanup(started, failure) {
                listId?.let { assertEquals(1, dao.deleteList(it)) }
            }
        }
    }
}
