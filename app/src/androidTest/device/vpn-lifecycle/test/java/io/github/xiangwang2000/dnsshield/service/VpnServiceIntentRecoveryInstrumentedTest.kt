package io.github.xiangwang2000.dnsshield.service

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import androidx.core.content.ContextCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.xiangwang2000.dnsshield.R
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VpnServiceIntentRecoveryInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val targetContext = instrumentation.targetContext
    private val userIntent = targetContext.getSharedPreferences(
        VPN_SERVICE_PREFERENCES,
        Context.MODE_PRIVATE
    )

    @Before
    fun resetState(): Unit = runBlocking {
        targetContext.startService(serviceIntent(DnsVpnService.ACTION_STOP))
        waitForLifecycle(VpnLifecycleState.STOPPED)
        userIntent.edit().clear().commit()
    }

    @After
    fun cleanup(): Unit = runBlocking {
        targetContext.startService(serviceIntent(DnsVpnService.ACTION_STOP))
        waitForLifecycle(VpnLifecycleState.STOPPED)
        userIntent.edit().clear().commit()
    }

    @Test
    fun explicitStartAndStopUseOnlyTheIsolatedVpnLifecyclePackageState() = runBlocking {
        assertNotEquals("io.github.xiangwang2000.dnsshield", targetContext.packageName)
        assertTrue(targetContext.packageName.endsWith(".vpnlifecycletest"))
        assertNull("Approve the isolated VPN lifecycle app's VPN before execution", VpnService.prepare(targetContext))

        ContextCompat.startForegroundService(targetContext, serviceIntent(DnsVpnService.ACTION_START))
        waitForDesiredState(expected = true)
        waitForLifecycle(VpnLifecycleState.RUNNING)
        waitForRecoveryService(expectedRunning = true)

        targetContext.startService(serviceIntent(DnsVpnService.ACTION_STOP))
        waitForDesiredState(expected = false)
        waitForLifecycle(VpnLifecycleState.STOPPED)
        waitForRecoveryService(expectedRunning = false)
    }

    @Test
    fun explicitStopSuppressesNullActionRecovery() = runBlocking {
        assertNull("Approve the isolated VPN lifecycle app's VPN before execution", VpnService.prepare(targetContext))
        ContextCompat.startForegroundService(targetContext, serviceIntent(DnsVpnService.ACTION_START))
        waitForLifecycle(VpnLifecycleState.RUNNING)
        targetContext.startService(serviceIntent(DnsVpnService.ACTION_STOP))
        waitForLifecycle(VpnLifecycleState.STOPPED)
        assertEquals(false, userIntent.getBoolean(VPN_DESIRED_ENABLED_KEY, true))

        ContextCompat.startForegroundService(targetContext, Intent(targetContext, DnsVpnService::class.java))
        kotlinx.coroutines.delay(500)
        assertEquals(VpnLifecycleState.STOPPED, DnsVpnService.lifecycleStateFlow.value)
        assertEquals(false, userIntent.getBoolean(VPN_DESIRED_ENABLED_KEY, true))

        ContextCompat.startForegroundService(targetContext, serviceIntent(VpnService.SERVICE_INTERFACE))
        kotlinx.coroutines.delay(500)
        assertEquals(VpnLifecycleState.STOPPED, DnsVpnService.lifecycleStateFlow.value)
        assertEquals(false, userIntent.getBoolean(VPN_DESIRED_ENABLED_KEY, true))

        targetContext.startService(Intent(targetContext, VpnRecoveryService::class.java))
        kotlinx.coroutines.delay(500)
        waitForRecoveryService(expectedRunning = false)
        assertEquals(VpnLifecycleState.STOPPED, DnsVpnService.lifecycleStateFlow.value)
        assertEquals(false, userIntent.getBoolean(VPN_DESIRED_ENABLED_KEY, true))
    }

    @Test
    fun systemVpnServiceActionRestoresPersistedUserIntent() = runBlocking {
        assertNull("Approve the isolated VPN lifecycle app's VPN before execution", VpnService.prepare(targetContext))
        ContextCompat.startForegroundService(targetContext, serviceIntent(DnsVpnService.ACTION_START))
        waitForLifecycle(VpnLifecycleState.RUNNING)
        targetContext.startService(serviceIntent(DnsVpnService.ACTION_STOP))
        waitForLifecycle(VpnLifecycleState.STOPPED)
        val store = VpnUserIntentStore(userIntent)
        assertTrue(store.persist(store.stageExplicitStart()))

        ContextCompat.startForegroundService(targetContext, serviceIntent(VpnService.SERVICE_INTERFACE))
        waitForLifecycle(VpnLifecycleState.RUNNING)
        assertEquals(true, userIntent.getBoolean(VPN_DESIRED_ENABLED_KEY, false))
    }

    @Test
    fun waitsForPreviousTcpStackBeforePublishingRunning() = runBlocking {
        previousStack().use { previous ->
            previous.start()
            startWhileTcpIsBusy()
        }
        waitForLifecycle(VpnLifecycleState.RUNNING)
        assertNull(DnsVpnService.protectionErrorMessageResourceFlow.value)
    }

    @Test
    fun stopCancelsPendingTcpStartup() = runBlocking {
        previousStack().use { previous ->
            previous.start()
            startWhileTcpIsBusy()
            targetContext.startService(serviceIntent(DnsVpnService.ACTION_STOP))
            withTimeout(2_000) { waitForLifecycle(VpnLifecycleState.STOPPED) }
            waitForRecoveryService(expectedRunning = false)
        }
        assertEquals(VpnLifecycleState.STOPPED, DnsVpnService.lifecycleStateFlow.value)
    }

    @Test
    fun busyTcpStackReportsFailureAndAllowsRetryAfterExit() = runBlocking {
        previousStack().use { previous ->
            previous.start()
            startWhileTcpIsBusy()
            waitForLifecycle(VpnLifecycleState.FAILED)
            assertEquals(R.string.vpn_tcp_still_stopping, DnsVpnService.protectionErrorMessageResourceFlow.value)
            waitForRecoveryService(expectedRunning = false)
        }
        ContextCompat.startForegroundService(targetContext, serviceIntent(DnsVpnService.ACTION_START))
        waitForLifecycle(VpnLifecycleState.RUNNING)
        assertNull(DnsVpnService.protectionErrorMessageResourceFlow.value)
    }

    private fun previousStack() = NativeDnsTcpRuntime(
        handler = { _, _ -> error("Unexpected DNS message") },
        sendPacket = { _, _ -> },
        onFailure = { error("Unexpected native exit") }
    )

    private suspend fun startWhileTcpIsBusy() {
        assertNull(VpnService.prepare(targetContext))
        ContextCompat.startForegroundService(targetContext, serviceIntent(DnsVpnService.ACTION_START))
        waitForLifecycle(VpnLifecycleState.STARTING)
        waitForRecoveryService(expectedRunning = true)
        delay(250)
        assertEquals(VpnLifecycleState.STARTING, DnsVpnService.lifecycleStateFlow.value)
    }

    // API 26+ still exposes this app's own services; verify the actual FGS record.
    @Suppress("DEPRECATION")
    private fun waitForRecoveryService(expectedRunning: Boolean) {
        val manager = targetContext.getSystemService(ActivityManager::class.java)
        fun matches(): Boolean {
            val service = manager.getRunningServices(20)
                .firstOrNull { it.service.className == VpnRecoveryService::class.java.name }
            return if (expectedRunning) service?.foreground == true else service == null
        }
        repeat(40) {
            if (matches()) return
            SystemClock.sleep(50)
        }
        assertTrue("VPN lifecycle recovery foreground service running=$expectedRunning", matches())
    }

    private fun serviceIntent(action: String): Intent =
        Intent(targetContext, DnsVpnService::class.java).setAction(action)

    private fun waitForDesiredState(expected: Boolean) {
        repeat(40) {
            if (userIntent.getBoolean(VPN_DESIRED_ENABLED_KEY, false) == expected) {
                return
            }
            SystemClock.sleep(50)
        }
        assertEquals(
            "VPN lifecycle service intent did not persist desiredEnabled=$expected",
            expected,
            userIntent.getBoolean(VPN_DESIRED_ENABLED_KEY, !expected)
        )
    }

    private suspend fun waitForLifecycle(expected: VpnLifecycleState) {
        withTimeout(15_000) {
            DnsVpnService.lifecycleStateFlow.first { it == expected }
        }
    }
}
