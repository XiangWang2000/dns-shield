package io.github.xiangwang2000.dnsshield.viewmodel

import android.app.Activity
import android.app.Application
import android.app.Instrumentation
import android.content.ComponentName
import android.content.ContextWrapper
import android.content.Intent
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.core.app.ActivityOptionsCompat
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.xiangwang2000.dnsshield.DnsShieldDashboard
import io.github.xiangwang2000.dnsshield.MainActivity
import io.github.xiangwang2000.dnsshield.service.DnsClientTerminalOutcome
import io.github.xiangwang2000.dnsshield.service.DnsDecisionReason
import io.github.xiangwang2000.dnsshield.service.DnsDiagnosticsSnapshot
import io.github.xiangwang2000.dnsshield.service.DnsLogRuntime
import io.github.xiangwang2000.dnsshield.service.DnsVpnService
import io.github.xiangwang2000.dnsshield.service.VpnLifecycleState
import io.github.xiangwang2000.dnsshield.service.VpnRuntimeState
import io.github.xiangwang2000.dnsshield.ui.theme.MyApplicationTheme
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VpnStartAuthorizationInstrumentedTest {
    @get:Rule
    val compose = createEmptyComposeRule()

    @Test
    fun delayedAuthorizationDoesNotToggleAlreadyRunningVpn() = runBlocking {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val lifecycle = VpnRuntimeState.lifecycle
        assertEquals("Run the authorization test with the VPN stopped.", VpnLifecycleState.STOPPED, lifecycle.value)
        val actions = mutableListOf<String?>()
        val consentRequests = mutableListOf<Int>()
        val consentIntent = Intent("io.github.xiangwang2000.dnsshield.test.VPN_CONSENT")
        val registry = object : ActivityResultRegistry(), ActivityResultRegistryOwner {
            override val activityResultRegistry: ActivityResultRegistry get() = this

            override fun <I, O> onLaunch(
                requestCode: Int,
                contract: ActivityResultContract<I, O>,
                input: I,
                options: ActivityOptionsCompat?
            ) {
                when (contract) {
                    is ActivityResultContracts.RequestPermission -> dispatchResult(requestCode, true)
                    is ActivityResultContracts.StartActivityForResult -> consentRequests += requestCode
                }
            }
        }

        var activity: MainActivity? = null
        try {
            val dashboard = instrumentation.startActivitySync(
                Intent(instrumentation.targetContext, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            ) as MainActivity
            activity = dashboard
            val context = object : ContextWrapper(dashboard) {
                override fun startService(service: Intent): ComponentName? {
                    actions += service.action
                    return service.component
                }

                override fun startForegroundService(service: Intent): ComponentName? = startService(service)
            }
            lateinit var viewModel: DnsVpnViewModel
            instrumentation.runOnMainSync {
                viewModel = ViewModelProvider(dashboard)[DnsVpnViewModel::class.java]
                dashboard.setContent {
                    CompositionLocalProvider(
                        LocalActivityResultRegistryOwner provides registry,
                        LocalContext provides context
                    ) {
                        MyApplicationTheme {
                            DnsShieldDashboard(viewModel = viewModel, prepareVpn = { consentIntent })
                        }
                    }
                }
            }

            val powerButton = compose.onNodeWithTag("power_button")
            powerButton.assertIsDisplayed().assertIsEnabled().performClick()
            dispatchApproval(instrumentation, registry, consentRequests.single())
            assertEquals(listOf(DnsVpnService.ACTION_START), actions)

            powerButton.assertIsDisplayed().assertIsEnabled().performClick()
            assertEquals(2, consentRequests.size)
            lifecycle.value = VpnLifecycleState.RUNNING
            withTimeout(5_000L) {
                viewModel.vpnLifecycleState.first { it == VpnLifecycleState.RUNNING }
            }
            dispatchApproval(instrumentation, registry, consentRequests.last())
            assertEquals("The late result must not ask for consent again.", 2, consentRequests.size)
            assertEquals(
                "A late authorization result must not stop an already-running VPN.",
                listOf(DnsVpnService.ACTION_START),
                actions
            )

            instrumentation.runOnMainSync { viewModel.toggleVpn(context) }
            assertEquals(listOf(DnsVpnService.ACTION_START, DnsVpnService.ACTION_STOP), actions)
        } finally {
            instrumentation.runOnMainSync {
                lifecycle.value = VpnLifecycleState.STOPPED
                activity?.finish()
            }
        }
    }

    @Test
    fun clearVpnLogsClearsProcessFlowsWhenServiceStartFails() = runBlocking<Unit> {
        val application = object : Application() {
            init { attachBaseContext(InstrumentationRegistry.getInstrumentation().targetContext) }
            override fun startService(service: Intent): ComponentName? =
                error("Clearing process data must not start the VPN service")
        }
        val viewModelStore = ViewModelStore()
        val viewModel = ViewModelProvider(
            viewModelStore,
            ViewModelProvider.AndroidViewModelFactory(application)
        )[DnsVpnViewModel::class.java]
        val foreground = DnsLogRuntime.isUiForeground
        try {
            DnsVpnService.setUiForeground(false)
            DnsVpnService.clearLogs()
            DnsVpnService.addLog("previous DNS log")
            val request = DnsLogRuntime.beginDnsRequest(System.nanoTime())
            DnsLogRuntime.recordDomainDecision("ads.example", DnsDecisionReason.PROTECTION_LIST)
            DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.BLOCKED)
            DnsVpnService.setUiForeground(true)
            withTimeout(5_000L) {
                viewModel.uiState.first {
                    it.logs.any { line -> line.contains("previous DNS log") } &&
                        it.diagnostics.blocked == 1L && it.blockedEvents.any { event -> event.domain == "ads.example" }
                }
            }

            viewModel.clearVpnLogs()

            // Force publication from the backing buffers so a UI-only clear cannot pass.
            DnsVpnService.setUiForeground(false)
            DnsVpnService.setUiForeground(true)
            assertTrue(DnsVpnService.liveLogsFlow.value.isEmpty())
            assertEquals(DnsDiagnosticsSnapshot(), DnsVpnService.diagnosticsFlow.value)
            assertTrue(DnsVpnService.liveDecisionEventsFlow.value.isEmpty())
            withTimeout(5_000L) {
                viewModel.uiState.first {
                    it.logs.isEmpty() &&
                        it.diagnostics == DnsDiagnosticsSnapshot() &&
                        it.blockedEvents.isEmpty()
                }
            }
        } finally {
            DnsVpnService.clearLogs()
            DnsVpnService.setUiForeground(foreground)
            viewModelStore.clear()
        }
    }

    private fun dispatchApproval(
        instrumentation: Instrumentation,
        registry: ActivityResultRegistry,
        requestCode: Int
    ) {
        var delivered = false
        instrumentation.runOnMainSync {
            delivered = registry.dispatchResult(requestCode, Activity.RESULT_OK, null)
        }
        assertTrue("The VPN authorization result must reach the dashboard.", delivered)
    }
}
