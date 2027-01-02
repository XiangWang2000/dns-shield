package io.github.xiangwang2000.dnsshield.service

import android.app.ActivityManager
import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.SystemClock
import androidx.core.content.ContextCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.xiangwang2000.dnsshield.BuildConfig
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.AppDatabase
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Keeps the VPN tunnel TUN lifecycle and fixture regressions together in one instrumentation suite. */
@RunWith(AndroidJUnit4::class)
class VpnTunnelRegressionInstrumentedTest {
    @Test
    fun ruleReloadInvalidatesCachedAnswerThroughTun() = runBlocking {
        val context = isolatedVpnTunnelContext()
        ensureVpnTunnelConsent(context)
        assertEquals(
            "Stop an existing VPN connection before running this isolated lifecycle test.",
            VpnLifecycleState.STOPPED,
            DnsVpnService.lifecycleStateFlow.value
        )

        val dao = AppDatabase.getDatabase(context).dnsDao()
        val domain = "vpn-tunnel-rule-${System.nanoTime()}.example.com"
        assertNull("Test domain unexpectedly already has a rule", dao.getUserDomainRule(domain, false))

        val fixture = VpnTunnelFakeUpstreamFixture(context)
        val upstream = fixture.upstream
        var serviceStartRequested = false
        var insertedRule: UserDomainRuleEntity? = null
        var testFailure: Throwable? = null

        suspend fun awaitRuleEvent(decision: DnsDecision, afterCount: Long = 0): Long {
            val events = withTimeout(5_000) {
                DnsVpnService.liveDecisionEventsFlow.first { snapshot ->
                    snapshot.any { it.domain == domain && it.recordCount > afterCount && it.decision == decision }
                }
            }
            val event = events.single { it.domain == domain }
            assertEquals(DnsDecisionReason.USER_RULE, event.reason)
            return event.recordCount
        }

        val wasForeground = DnsLogRuntime.isUiForeground
        try {
            fixture.install()
            DnsVpnService.setUiForeground(true)

            insertedRule = UserDomainRuleEntity(domain = domain, action = "BLOCK", includeSubdomains = false)
            dao.replaceUserDomainRule(insertedRule)

            serviceStartRequested = true
            ContextCompat.startForegroundService(
                context,
                Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START)
            )
            waitForVpnTunnelLifecycle(VpnLifecycleState.RUNNING, 20_000L)

            assertEquals(3, vpnTunnelResponseCode(awaitVpnTunnelRcode(domain, 3)))
            assertEquals("A blocked query must not reach the fake upstream.", 0, upstream.count(domain))

            val blockedCount = awaitRuleEvent(DnsDecision.BLOCK)
            insertedRule = UserDomainRuleEntity(domain = domain, action = "ALLOW", includeSubdomains = false)
            dao.replaceUserDomainRule(insertedRule)
            context.startService(reloadIntent(context))
            assertVpnTunnelDnsAnswer(awaitVpnTunnelRcode(domain, 0))
            assertTrue("The allowed query must reach the fake upstream.", upstream.waitForCount(domain, 1, 2_000L))

            val allowedCount = awaitRuleEvent(DnsDecision.ALLOW, blockedCount)
            assertVpnTunnelDnsAnswer(awaitVpnTunnelRcode(domain, 0))
            val cachedCount = awaitRuleEvent(DnsDecision.ALLOW, allowedCount)
            assertEquals("A repeated allowed query must use its cache entry.", 1, upstream.count(domain))

            insertedRule = UserDomainRuleEntity(domain = domain, action = "BLOCK", includeSubdomains = false)
            dao.replaceUserDomainRule(insertedRule)
            context.startService(reloadIntent(context))
            assertEquals(3, vpnTunnelResponseCode(awaitVpnTunnelRcode(domain, 3)))
            assertEquals(
                "A cached positive answer must not survive the BLOCK reload.",
                1,
                upstream.count(domain)
            )
            awaitRuleEvent(DnsDecision.BLOCK, cachedCount)
            assertNull("Fake upstream thread failed.", upstream.failure)
        } catch (failure: Throwable) {
            testFailure = failure
            throw failure
        } finally {
            DnsVpnService.setUiForeground(wasForeground)
            fixture.cleanup(serviceStartRequested, testFailure) {
                insertedRule?.let { dao.deleteUserDomainRule(domain, false, it.revision) }
            }
        }
    }

    @Test
    @Suppress("DEPRECATION") // Android still reports the caller's own started services.
    fun latePolicyReloadAfterStopDoesNotLeaveServiceStarted() = runBlocking {
        val context = isolatedVpnTunnelContext()
        ensureVpnTunnelConsent(context)
        assertEquals(VpnLifecycleState.STOPPED, DnsVpnService.lifecycleStateFlow.value)
        val fixture = VpnTunnelFakeUpstreamFixture(context)
        var testFailure: Throwable? = null
        var startRequested = false
        try {
            fixture.install()
            startRequested = true
            ContextCompat.startForegroundService(
                context,
                Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START)
            )
            waitForVpnTunnelLifecycle(VpnLifecycleState.RUNNING, 20_000L)
            val manager = context.getSystemService(ActivityManager::class.java)
            fun serviceStarted() = manager.getRunningServices(Int.MAX_VALUE).any {
                it.service == ComponentName(context, DnsVpnService::class.java) && it.started
            }
            assertTrue("The running VPN must be a started service.", serviceStarted())
            // Submit both requests before the main thread can handle STOP.
            InstrumentationRegistry.getInstrumentation().runOnMainSync {
                context.startService(Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_STOP))
                context.startService(reloadIntent(context))
            }
            waitForVpnTunnelLifecycle(VpnLifecycleState.STOPPED, 10_000L)
            assertTrue(
                "A late reload left the stopped VPN service started.",
                withTimeoutOrNull(5_000L) {
                    while (serviceStarted()) delay(50L)
                    true
                } == true
            )
            startRequested = false
        } catch (failure: Throwable) {
            testFailure = failure
            throw failure
        } finally {
            fixture.cleanup(startRequested, testFailure) {}
        }
    }

    @Test
    fun committedLocalBlocklistChangesReachRunningVpnWithoutReloadIntent() = runBlocking {
        val context = isolatedVpnTunnelContext()
        ensureVpnTunnelConsent(context)
        assertEquals(
            "Stop an existing VPN connection before running this local blocklist test.",
            VpnLifecycleState.STOPPED,
            DnsVpnService.lifecycleStateFlow.value
        )

        val blocklistDao = AppDatabase.getDatabase(context).localBlocklistDao()
        val domain = "vpn-tunnel-local-list-${System.nanoTime()}.example.com"
        assertTrue("The synthetic domain must not already be enabled.", domain !in blocklistDao.getEnabledDomains())

        val fixture = VpnTunnelFakeUpstreamFixture(context)
        val upstream = fixture.upstream
        var serviceStartRequested = false
        var importedListId: Long? = null
        var testFailure: Throwable? = null

        try {
            fixture.install()

            serviceStartRequested = true
            ContextCompat.startForegroundService(
                context,
                Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START)
            )
            waitForVpnTunnelLifecycle(VpnLifecycleState.RUNNING, 20_000L)

            assertVpnTunnelDnsAnswer(awaitVpnTunnelRcode(domain, 0))
            assertEquals("The initial allowed query must reach the fake upstream.", 1, upstream.count(domain))

            val listId = blocklistDao.importList(
                name = "vpn-tunnel-local-${System.nanoTime()}",
                domains = setOf(domain)
            )
            importedListId = listId
            assertTrue("The imported domain must be committed as enabled.", domain in blocklistDao.getEnabledDomains())

            assertEquals(3, vpnTunnelResponseCode(awaitVpnTunnelRcode(domain, 3)))
            assertEquals("The newly blocked query must not reach upstream.", 1, upstream.count(domain))
            assertEquals(VpnLifecycleState.RUNNING, DnsVpnService.lifecycleStateFlow.value)

            assertEquals("Disabling the local list must commit.", 1, blocklistDao.setEnabled(listId, false))
            assertTrue("The disabled domain must leave the enabled policy.", domain !in blocklistDao.getEnabledDomains())

            assertVpnTunnelDnsAnswer(awaitVpnTunnelRcode(domain, 0))
            assertTrue(
                "The re-allowed query must reach upstream after the list is disabled.",
                upstream.waitForCount(domain, 2, 2_000L)
            )
            assertEquals(VpnLifecycleState.RUNNING, DnsVpnService.lifecycleStateFlow.value)
            assertNull("Fake upstream thread failed.", upstream.failure)
        } catch (failure: Throwable) {
            testFailure = failure
            throw failure
        } finally {
            fixture.cleanup(serviceStartRequested, testFailure) {
                importedListId?.let { blocklistDao.deleteList(it) }
            }
        }
    }

    @Test
    fun blockingPauseAllowsDnsUntilExpiryThenBlocksWithVpnRunning() = runBlocking {
        val context = isolatedVpnTunnelContext()
        ensureVpnTunnelConsent(context)
        assertEquals(
            "Stop an existing VPN connection before running this isolated pause test.",
            VpnLifecycleState.STOPPED,
            DnsVpnService.lifecycleStateFlow.value
        )

        val testHooks = DnsVpnService.testHooks
        val dao = AppDatabase.getDatabase(context).dnsDao()
        val domain = "vpn-tunnel-pause-" + System.nanoTime() + ".example.com"
        assertNull("Test domain unexpectedly already has a rule.", dao.getUserDomainRule(domain, false))

        val fixture = VpnTunnelFakeUpstreamFixture(context)
        var serviceStartRequested = false
        var insertedRule: UserDomainRuleEntity? = null
        var testFailure: Throwable? = null

        try {
            fixture.install()
            insertedRule = UserDomainRuleEntity(domain = domain, action = "BLOCK", includeSubdomains = false)
            dao.replaceUserDomainRule(insertedRule)

            val tunnelChangesBeforeStart = testHooks.vpnTunnelChangeCount()
            serviceStartRequested = true
            ContextCompat.startForegroundService(
                context,
                Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START)
            )
            waitForVpnTunnelLifecycle(VpnLifecycleState.RUNNING, 20_000L)

            val queryId = 0xA140
            // Confirm the tunnel is carrying DNS before checking policy transitions with the same query.
            assertEquals(3, vpnTunnelResponseCode(awaitVpnTunnelRcode(domain, 3, transactionId = queryId)))
            assertEquals("The blocked query must not reach the fake upstream.", 0, fixture.upstream.count(domain))
            assertEquals(VpnLifecycleState.RUNNING, DnsVpnService.lifecycleStateFlow.value)

            val originalTunnelChangeCount = testHooks.vpnTunnelChangeCount()
            assertEquals(
                "Starting must establish one VPN tunnel.",
                tunnelChangesBeforeStart + 1,
                originalTunnelChangeCount
            )
            testHooks.setVpnTunnelTestBlockingPauseDurationMillis(10_000L)
            assertTrue(
                "The running VPN must accept its normal pause toggle.",
                DnsVpnService.requestToggleBlockingPause()
            )
            val pauseUntil = withTimeout(5_000L) {
                DnsVpnService.blockingPauseUntilElapsedRealtimeFlow.first { it != null }
            }
            assertTrue(
                "The pause must remain active for the DNS allow query.",
                pauseUntil != null && pauseUntil > SystemClock.elapsedRealtime()
            )

            assertVpnTunnelDnsAnswer(sendVpnTunnelDnsQuery(domain, queryId))
            assertTrue(
                "The pause must allow the query to reach the loopback upstream.",
                fixture.upstream.waitForCount(domain, 1, 5_000L)
            )
            assertEquals(VpnLifecycleState.RUNNING, DnsVpnService.lifecycleStateFlow.value)
            assertEquals(
                "Pausing must keep the original VPN tunnel.",
                originalTunnelChangeCount,
                testHooks.vpnTunnelChangeCount()
            )

            withTimeout(15_000L) {
                DnsVpnService.blockingPauseUntilElapsedRealtimeFlow.first { it == null }
            }
            assertTrue(
                "Pause expiry must not precede its monotonic deadline.",
                pauseUntil?.let { SystemClock.elapsedRealtime() >= it } == true
            )
            assertEquals(VpnLifecycleState.RUNNING, DnsVpnService.lifecycleStateFlow.value)
            assertEquals(3, vpnTunnelResponseCode(sendVpnTunnelDnsQuery(domain, queryId)))
            assertEquals(
                "The expired pause must block again without another upstream request.",
                1,
                fixture.upstream.count(domain)
            )
            assertEquals(VpnLifecycleState.RUNNING, DnsVpnService.lifecycleStateFlow.value)
            assertEquals(
                "Pause expiry must keep the original VPN tunnel.",
                originalTunnelChangeCount,
                testHooks.vpnTunnelChangeCount()
            )
            assertNull("Fake upstream thread failed.", fixture.upstream.failure)
        } catch (failure: Throwable) {
            testFailure = failure
            throw failure
        } finally {
            fixture.cleanup(serviceStartRequested, testFailure) {
                try {
                    insertedRule?.let { dao.deleteUserDomainRule(domain, false, it.revision) }
                } finally {
                    testHooks.setVpnTunnelTestBlockingPauseDurationMillis(null)
                }
            }
        }
    }

    private fun reloadIntent(context: Context) =
        Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_RELOAD_DOMAIN_POLICY)

    @Test
    fun rejectsUniqueOverflowAndStopsWithPendingQueries() = runBlocking {
        val context = isolatedVpnTunnelContext()
        ensureVpnTunnelConsent(context)
        assertEquals(
            "Stop an existing VPN connection before running this isolated lifecycle test.",
            VpnLifecycleState.STOPPED,
            DnsVpnService.lifecycleStateFlow.value
        )

        val fixture = VpnTunnelFakeUpstreamFixture(context)
        val upstream = fixture.upstream
        var heldClient: DatagramSocket? = null
        var serviceStartRequested = false
        var testFailure: Throwable? = null

        try {
            fixture.install()

            serviceStartRequested = true
            ContextCompat.startForegroundService(
                context,
                Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START)
            )
            waitForVpnTunnelLifecycle(VpnLifecycleState.RUNNING, 20_000L)
            val runId = System.nanoTime().toString(36)
            assertVpnTunnelDnsAnswer(awaitVpnTunnelRcode("vpn-tunnel-admission-ready-$runId.example.invalid", 0))
            val readyDeadline = SystemClock.elapsedRealtime() + 2_000L
            while (DnsVpnService.testHooks.diagnosticsSnapshot().pending > 0 && SystemClock.elapsedRealtime() < readyDeadline) {
                SystemClock.sleep(10L)
            }
            assertEquals("The readiness probe must finish before filling the slots.", 0L, DnsVpnService.testHooks.diagnosticsSnapshot().pending)
            DnsVpnService.testHooks.resetVpnTunnelDiagnostics()
            val diagnosticsBefore = DnsVpnService.testHooks.diagnosticsSnapshot()

            val busyDomains = (0 until MAX_UNIQUE_QUERIES).map {
                "vpn-tunnel-admission-$runId-$it.example.invalid"
            }
            upstream.droppedDomains.addAll(busyDomains)
            val tunDnsAddress = InetAddress.getByName(DnsVpnService.DUMMY_DNS_IP)
            val client = DatagramSocket().also { heldClient = it }
            val fillDeadline = SystemClock.elapsedRealtime() + 3_000L
            // Pace against real upstream receipts so TUN ingress cannot drop a startup burst.
            for ((index, domain) in busyDomains.withIndex()) {
                val remaining = fillDeadline - SystemClock.elapsedRealtime()
                if (remaining <= 0) break
                val query = buildVpnTunnelDnsQuery(domain, 0x6200 + index)
                client.send(DatagramPacket(query, query.size, tunDnsAddress, 53))
                if (!upstream.waitForCount(domain, 1, remaining)) break
            }
            val saturated = DnsVpnService.testHooks.diagnosticsSnapshot()
            assertEquals(
                "Held queries did not reach the fake upstream: TUN received=${saturated.received}, " +
                    "UDP attempts=${saturated.udpAttempts}, pending=${saturated.pending}, " +
                    "failed=${saturated.failed}, overloaded=${saturated.overloaded}, fake failure=${upstream.failure}",
                MAX_UNIQUE_QUERIES,
                busyDomains.count { upstream.count(it) > 0 }
            )
            assertEquals(
                "All 24 admitted queries must still be pending before the overflow probe.",
                MAX_UNIQUE_QUERIES.toLong(),
                saturated.pending
            )
            assertEquals(diagnosticsBefore.overloaded, saturated.overloaded)

            val overflowDomain = "vpn-tunnel-admission-overflow-$runId.example.invalid"
            val response = sendVpnTunnelDnsQuery(overflowDomain, 0x6300, timeoutMillis = 1_500)
            assertEquals("A query beyond the 24-key cap must receive SERVFAIL.", 2, vpnTunnelResponseCode(response))
            val afterOverflow = DnsVpnService.testHooks.diagnosticsSnapshot()
            assertEquals(saturated.overloaded + 1, afterOverflow.overloaded)
            // The overflow probe may still be completing its response.
            assertTrue("A held upstream query must still be pending before stop.", afterOverflow.pending > 1)

            val stopStartedAt = SystemClock.elapsedRealtime()
            context.startService(Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_STOP))
            waitForVpnTunnelLifecycle(VpnLifecycleState.STOPPED, 5_000L)
            assertTrue(
                "Stopping with pending upstream work exceeded 2.5 seconds.",
                SystemClock.elapsedRealtime() - stopStartedAt < 2_500L
            )
            assertEquals("STOPPED must leave no pending queries.", 0L, DnsVpnService.testHooks.diagnosticsSnapshot().pending)
            serviceStartRequested = false

            // Once DNS workers have stopped, let the fake receiver drain queued datagrams.
            val markerDomain = "vpn-tunnel-admission-drain-$runId.example.invalid"
            upstream.droppedDomains.add(markerDomain)
            val marker = buildVpnTunnelDnsQuery(markerDomain, 0x6301)
            DatagramSocket().use { socket ->
                socket.send(DatagramPacket(marker, marker.size, InetAddress.getByName("127.0.0.1"), upstream.port))
            }
            assertTrue("The fake upstream must observe the drain marker.", upstream.waitForCount(markerDomain, 1, 2_000L))
            assertEquals("The rejected overflow must not reach upstream.", 0, upstream.count(overflowDomain))

            // A stopped reader must leave the next session able to read from its own TUN.
            serviceStartRequested = true
            ContextCompat.startForegroundService(
                context,
                Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START)
            )
            waitForVpnTunnelLifecycle(VpnLifecycleState.RUNNING, 20_000L)
            assertVpnTunnelDnsAnswer(awaitVpnTunnelRcode("vpn-tunnel-restart-$runId.example.invalid", 0))
        } catch (failure: Throwable) {
            testFailure = failure
            throw failure
        } finally {
            fixture.cleanup(serviceStartRequested, testFailure) {
                heldClient?.close()
            }
        }
    }

    private companion object {
        const val MAX_UNIQUE_QUERIES = 24
    }

    @Test
    fun restoresSettingsAfterQueuedStopFromFailedState() = runBlocking {
        val context = isolatedVpnTunnelContext()
        val lifecycle = VpnRuntimeState.lifecycle
        assertEquals(VpnLifecycleState.STOPPED, lifecycle.value)
        val preferences = context.getSharedPreferences(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_PREFS_NAME, Context.MODE_PRIVATE)
        val savedPreferences = preferences.all
        val queuedStopActions = mutableListOf<String?>()
        val queuedStopContext = object : ContextWrapper(context) {
            override fun startService(service: Intent): ComponentName? {
                queuedStopActions += service.action
                assertEquals(DnsVpnService.ACTION_STOP, service.action)
                return service.component
            }

            override fun stopService(service: Intent): Boolean =
                throw AssertionError("The queued stop must be allowed to finish before falling back.")
        }
        val fixture = VpnTunnelFakeUpstreamFixture(queuedStopContext)
        try {
            fixture.install()
            lifecycle.value = VpnLifecycleState.FAILED
            supervisorScope {
                // Deliver STOPPED only after cleanup has begun waiting for the queued stop.
                val cleanup = async(start = CoroutineStart.UNDISPATCHED) {
                    fixture.cleanup(serviceStartRequested = true, primaryFailure = null)
                }
                val waitedForStop = !cleanup.isCompleted
                try {
                    assertTrue("Cleanup must wait for the queued stop.", waitedForStop)
                    assertEquals(listOf(DnsVpnService.ACTION_STOP), queuedStopActions)
                    assertEquals("127.0.0.1", preferences.getString(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_UPSTREAM_HOST_KEY, null))
                    assertEquals(fixture.upstream.port, preferences.getInt(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_UPSTREAM_PORT_KEY, -1))
                } finally {
                    lifecycle.value = VpnLifecycleState.STOPPED
                    cleanup.await()
                }
            }
            assertEquals(savedPreferences, preferences.all)
        } finally {
            lifecycle.value = VpnLifecycleState.STOPPED
            fixture.cleanup(serviceStartRequested = false, primaryFailure = null)
        }
    }

    @Test
    fun ipv4OverlapOnPhysicalDefaultStopsRunningVpn() = runBlocking {
        val context = isolatedVpnTunnelContext()
        ensureVpnTunnelConsent(context)
        val manager = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
        // The previous fixture may have stopped before Android switches the app default off its VPN.
        fun physicalDefaultNetwork() = manager.activeNetwork?.takeIf {
            manager.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
        }
        val physicalDefault = checkNotNull(withTimeoutOrNull(5_000L) {
            var network = physicalDefaultNetwork()
            while (network == null) {
                delay(50)
                network = physicalDefaultNetwork()
            }
            network
        }) { "Expected a non-VPN default network before starting the overlap test." }
        val fixture = VpnTunnelFakeUpstreamFixture(context)
        val hooks = DnsVpnService.testHooks
        val previousObservation = hooks.vpnTunnelUnderlyingNetworkSnapshot.get()
        var serviceStartRequested = false
        var testFailure: Throwable? = null
        try {
            fixture.install()
            serviceStartRequested = true
            ContextCompat.startForegroundService(
                context,
                Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START)
            )
            waitForVpnTunnelLifecycle(VpnLifecycleState.RUNNING, 20_000L)
            val observed = checkNotNull(withTimeoutOrNull(10_000) {
                var snapshot = hooks.vpnTunnelUnderlyingNetworkSnapshot.get()
                while (snapshot == null || snapshot === previousObservation ||
                    (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                        snapshot.selectedNetworkId != physicalDefault.networkHandle)
                ) {
                    delay(50)
                    snapshot = hooks.vpnTunnelUnderlyingNetworkSnapshot.get()
                }
                snapshot
            }) {
                "Expected fresh physical network ${physicalDefault.networkHandle}, " +
                    "selected ${hooks.vpnTunnelUnderlyingNetworkSnapshot.get()?.selectedNetworkId}."
            }

            hooks.reportVpnTunnelIpv4Overlap(physicalDefault.networkHandle)

            assertEquals(
                "Overlap on the physical default must stop the VPN (selected network ID was " +
                    observed.selectedNetworkId + ").",
                VpnLifecycleState.FAILED,
                withTimeoutOrNull(5_000) {
                    DnsVpnService.lifecycleStateFlow.first { it == VpnLifecycleState.FAILED }
                }
            )
            assertEquals(R.string.vpn_ipv4_address_conflict, DnsVpnService.protectionErrorMessageResourceFlow.value)
        } catch (failure: Throwable) {
            testFailure = failure
            throw failure
        } finally {
            fixture.cleanup(serviceStartRequested, testFailure)
        }
    }

    private fun isolatedVpnTunnelContext(): Context {
        assertTrue("Run only the isolated .vpntunneltest target.", BuildConfig.VPN_TUNNEL_DEVICE_TEST)
        val context = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext
        assertEquals("io.github.xiangwang2000.dnsshield.vpntunneltest", context.packageName)
        return context
    }
}
