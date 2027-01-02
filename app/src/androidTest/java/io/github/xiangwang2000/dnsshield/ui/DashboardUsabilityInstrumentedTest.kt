package io.github.xiangwang2000.dnsshield.ui

import android.content.Intent
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.ui.Modifier
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.annotation.StringRes
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.xiangwang2000.dnsshield.DnsShieldScreen
import io.github.xiangwang2000.dnsshield.MainActivity
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.service.DnsDecision
import io.github.xiangwang2000.dnsshield.service.DnsDecisionEvent
import io.github.xiangwang2000.dnsshield.service.DnsDecisionReason
import io.github.xiangwang2000.dnsshield.service.DnsDiagnosticsSnapshot
import io.github.xiangwang2000.dnsshield.service.DnsTransportStatus
import io.github.xiangwang2000.dnsshield.service.DnsUpstreamDnssecObservation
import io.github.xiangwang2000.dnsshield.service.UnderlyingNetworkConnectivity
import io.github.xiangwang2000.dnsshield.service.VpnLifecycleState
import io.github.xiangwang2000.dnsshield.blocking.RuleBlocklistSource
import io.github.xiangwang2000.dnsshield.blocking.RulePolicyStatus
import io.github.xiangwang2000.dnsshield.viewmodel.AppInfo
import io.github.xiangwang2000.dnsshield.viewmodel.CustomDnsServerInput
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleSaveResult
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleUndoToken
import io.github.xiangwang2000.dnsshield.ui.theme.MyApplicationTheme
import io.github.xiangwang2000.dnsshield.viewmodel.DnsShieldUiState
import kotlinx.coroutines.CompletableDeferred
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

// Test user actions through Android accessibility, independently of Compose internals.
@RunWith(AndroidJUnit4::class)
class DashboardUsabilityInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val ui = UiTestDriver(instrumentation, "ui-checks-20261029")
    private var activity: MainActivity? = null
    private val server = DnsServer(id = 1, name = "Test resolver", primaryIp = "8.8.8.8", secondaryIp = "8.8.4.4", isActive = true)

    @After
    fun finishActivity() {
        activity?.let { current -> instrumentation.runOnMainSync { current.finish() } }
    }

    @Test
    fun customDnsSaveCannotRepeatAndFailureKeepsEnteredValues() {
        val attempts = AtomicInteger()
        val result = CompletableDeferred<String?>()
        render(onAddDns = { attempts.incrementAndGet(); result.await() })
        ui.clickVisible("add_dns_button", "control_center_list")
        val fallbackSwitch = ui.requireNode("dialog_plaintext_fallback_switch")
        assertTrue(fallbackSwitch.isCheckable)
        val plaintextEnabled = fallbackSwitch.checkedCompat
        assertFalse("A new resolver must use encrypted DNS by default", plaintextEnabled)
        ui.setText("dialog_dns_name_input", "My resolver")
        ui.setText("dialog_dns_primary_input", "8.8.8.8")
        ui.click("dialog_confirm_button")
        ui.waitUntil { attempts.get() == 1 }
        ui.waitUntil { !ui.requireNode("dialog_confirm_button").isEnabled }
        assertFalse("Saving must disable duplicate submission", ui.requireNode("dialog_confirm_button").isEnabled)
        ui.requireNode("dialog_confirm_button").performAction(AccessibilityNodeInfo.ACTION_CLICK)
        SystemClock.sleep(100)
        assertEquals(1, attempts.get())
        result.complete("這個名稱已存在，請換一個名稱。")
        ui.waitUntil { ui.findNode("dialog_dns_save_error") != null }
        assertTrue(ui.textIn(ui.requireNode("dialog_dns_save_error")).contains("名稱已存在"))
        assertTrue(ui.textIn(ui.requireNode("dialog_dns_name_input")).contains("My resolver"))
        assertTrue(ui.requireNode("dialog_confirm_button").isEnabled)
    }

    @Test
    fun customDnsFormAcceptsIpv6PrimaryAndBackupAddresses() {
        val attempts = AtomicInteger()
        val result = CompletableDeferred<String?>()
        val primaryIpv6 = "2001:4860:4860::8888"
        val secondaryIpv6 = "2606:4700:4700::1001"
        val submitted = AtomicReference<CustomDnsServerInput>()
        render(onAddDns = { input ->
            submitted.set(input)
            attempts.incrementAndGet()
            result.await()
        })
        ui.clickVisible("add_dns_button", "control_center_list")
        ui.setText("dialog_dns_name_input", "IPv6 resolver")
        ui.scrollFormFieldIntoView("dialog_dns_primary_input", "dialog_dns_form")
        ui.setText("dialog_dns_primary_input", primaryIpv6)
        assertTrue(ui.textIn(ui.requireNode("dialog_dns_primary_input")).contains(primaryIpv6))
        ui.scrollFormFieldIntoView("dialog_dns_secondary_input", "dialog_dns_form")
        ui.setText("dialog_dns_secondary_input", secondaryIpv6)
        assertTrue(ui.textIn(ui.requireNode("dialog_dns_secondary_input")).contains(secondaryIpv6))
        ui.capture("ipv6-resolver-form.png")
        ui.click("dialog_confirm_button")

        ui.waitUntil { attempts.get() == 1 }
        assertEquals("IPv6 resolver", submitted.get().name)
        assertEquals(primaryIpv6, submitted.get().primaryIp)
        assertEquals(secondaryIpv6, submitted.get().secondaryIp)
        assertNull(ui.findNode("dialog_dns_save_error"))
        result.complete(null)
        ui.waitUntil { ui.findNode("dialog_confirm_button") == null }
        assertEquals(1, attempts.get())
    }

    // The Boolean accessor is needed on the supported API 24-35 devices.
    @Test
    fun resolverSelectionAndFallbackHaveSeparateActions() {
        val selections = AtomicInteger()
        val fallbackChanges = AtomicInteger()
        render(onSelect = { selections.incrementAndGet() }, onFallback = { fallbackChanges.incrementAndGet() })
        assertNull("Resolver choices start collapsed", ui.findNode("dns_server_card_1"))
        assertTrue(ui.textIn(ui.requireNode("toggle_dns_resolver_list")).contains(localizedString(R.string.dashboard_change_resolver)))
        ui.clickVisible("toggle_dns_resolver_list", "control_center_list")
        ui.scrollVisible("dns_server_card_1", "control_center_list")
        ui.clickVisible("dns_plaintext_fallback_1", "control_center_list")
        ui.waitUntil { fallbackChanges.get() == 1 }
        assertEquals(0, selections.get())
        // The fallback switch can be a full viewport below the selection row.
        ui.scrollInSmallSteps("select_dns_1", "control_center_list", listOf("dns_plaintext_fallback_1"))
        ui.click("select_dns_1")
        ui.waitUntil { selections.get() == 1 }
        assertEquals(1, fallbackChanges.get())
        assertTrue("Selection must expose native radio state", ui.requireNode("select_dns_1").let { it.isCheckable && it.checkedCompat })
    }

    @Test
    fun activeCustomResolverMustBeSwitchedBeforeDeletion() {
        val custom = server.copy(isCustom = true)
        render(state = mutableStateOf(DnsShieldUiState(dnsServers = listOf(custom), activeDnsServer = custom)))
        ui.clickVisible("toggle_dns_resolver_list", "control_center_list")
        ui.scrollInSmallSteps("delete_dns_1", "control_center_list", listOf("dns_plaintext_fallback_1"))
        ui.click("delete_dns_1")
        ui.waitUntil { ui.countText(localizedString(R.string.dashboard_active_dns_title)) == 1 }
        assertEquals(0, ui.countText(localizedString(R.string.dashboard_delete)))
    }

    @Test
    fun resolverFailureNoticeRemainsVisibleAtScrolledResolver() {
        val resolvers = (1..8).map { id ->
            DnsServer(
                id = id,
                name = "Plaintext resolver $id",
                primaryIp = "192.0.2.$id",
                secondaryIp = null,
                isActive = id == 8,
                allowPlaintextFallback = true
            )
        }
        val activeResolver = resolvers.last()
        val state = mutableStateOf(DnsShieldUiState(dnsServers = resolvers, activeDnsServer = activeResolver))
        val fallbackAttempts = AtomicInteger()
        val failureMessage = localizedString(R.string.resolver_requires_encrypted_endpoint)
        render(
            onFallback = {
                fallbackAttempts.incrementAndGet()
                state.value = state.value.copy(resolverNotice = failureMessage)
            },
            state = state,
            onDismissResolverNotice = { state.value = state.value.copy(resolverNotice = null) }
        )

        ui.clickVisible("toggle_dns_resolver_list", "control_center_list")
        val fallbackTag = "dns_plaintext_fallback_${activeResolver.id}"
        ui.clickVisible(fallbackTag, "control_center_list")
        ui.waitUntil {
            fallbackAttempts.get() == 1 && ui.findNode("resolver_notice")?.let { node ->
                node.isVisibleToUser && ui.textIn(node).contains(failureMessage)
            } == true
        }
        assertTrue("Showing the notice must not scroll to the top", ui.findNode("protection_status_card")?.isVisibleToUser != true)

        ui.click("resolver_notice_dismiss")
        ui.waitUntil { ui.findNode("resolver_notice")?.isVisibleToUser != true }
        assertTrue("Dismissing the notice must not move the resolver list", ui.requireNode(fallbackTag).isVisibleToUser)
        ui.clickVisible(fallbackTag, "control_center_list")
        ui.waitUntil {
            fallbackAttempts.get() == 2 && ui.findNode("resolver_notice")?.let { node ->
                node.isVisibleToUser && ui.textIn(node).contains(failureMessage)
            } == true
        }
        assertTrue("A repeated failure must not scroll to the top", ui.findNode("protection_status_card")?.isVisibleToUser != true)
    }

    @Test
    fun domainRuleSaveCannotRepeatAndFailureKeepsInput() {
        val attempts = AtomicInteger()
        val result = CompletableDeferred<DomainRuleSaveResult>()
        render(onSaveRule = { attempts.incrementAndGet(); result.await() })
        ui.click("tab_domain_rules")
        ui.click("add_domain_rule_button")
        ui.setText("domain_rule_input", "example.com")
        ui.click("save_domain_rule_button")
        ui.waitUntil { attempts.get() == 1 }
        ui.waitUntil { !ui.requireNode("save_domain_rule_button").isEnabled }
        assertFalse(ui.requireNode("save_domain_rule_button").isEnabled)
        result.complete(DomainRuleSaveResult.ValidationError("規則無法儲存，請稍後再試。"))
        ui.waitUntil { ui.requireNode("save_domain_rule_button").isEnabled }
        assertTrue(ui.textIn(ui.requireNode("domain_rule_input")).contains("example.com"))
        assertEquals(1, attempts.get())
    }

    @Test
    fun oppositeManualRuleRequiresConfirmationAndRevisionMatch() {
        val attempts = AtomicInteger()
        val existing = UserDomainRuleEntity(
            domain = "example.com",
            action = "BLOCK",
            includeSubdomains = false,
            revision = "existing-revision"
        )
        val revisions = mutableListOf<String?>()
        render(onSaveRule = { expectedRevision ->
            revisions += expectedRevision
            if (attempts.incrementAndGet() == 1) {
                DomainRuleSaveResult.Conflict(existing)
            } else {
                DomainRuleSaveResult.Saved
            }
        })
        ui.click("tab_domain_rules")
        ui.click("add_domain_rule_button")
        ui.setText("domain_rule_input", "example.com")
        ui.click("save_domain_rule_button")
        val existingConflict = localizedString(
            R.string.management_existing_rule_conflict,
            "example.com",
            localizedString(R.string.management_domain_action_block),
            localizedString(R.string.management_domain_only)
        )
        ui.waitUntil { ui.countText(existingConflict) == 1 }
        assertEquals(1, attempts.get())
        ui.click("confirm_replace_domain_rule_button")
        ui.waitUntil { ui.findNode("confirm_replace_domain_rule_button") == null }
        assertEquals(2, attempts.get())
        assertEquals(listOf(null, "existing-revision"), revisions)
    }

    @Test
    fun sharedDohEndpointIsShownOnce() {
        render()
        ui.clickVisible("toggle_dns_resolver_list", "control_center_list")
        ui.clickVisible("dns_endpoint_details_1", "control_center_list")
        val endpointUrl = "https://dns.google/dns-query"
        val endpoint = localizedString(R.string.dashboard_doh_endpoint, endpointUrl)
        ui.waitUntil { ui.countText(endpoint) == 1 }
        assertEquals(0, ui.countText(localizedString(R.string.dashboard_primary_doh_endpoint, endpointUrl)))
        assertEquals(0, ui.countText(localizedString(R.string.dashboard_backup_doh_endpoint, endpointUrl)))
        assertEquals(1, ui.countText(localizedString(R.string.dashboard_shared_doh)))
        ui.capture("shared-doh.png")
    }

    @Test
    fun allowingLoggedDomainUpdatesCurrentRuleAndUndoRestoresAction() {
        val domain = "ads.example.com"
        val rule = UserDomainRuleEntity(domain = domain, action = "ALLOW", includeSubdomains = false)
        val state = mutableStateOf(DnsShieldUiState(
            blockedEvents = listOf(DnsDecisionEvent(7, domain, DnsDecision.BLOCK,
                DnsDecisionReason.PROTECTION_LIST, 1_000L, recordCount = 4L))
        ))
        val attempts = AtomicInteger()
        val undos = AtomicInteger()
        render(
            state = state,
            onAllowDomain = {
                assertEquals(domain, it)
                attempts.incrementAndGet()
                state.value = state.value.copy(userDomainRules = listOf(rule))
                DomainRuleUndoToken(domain, false, rule.revision, null)
            },
            onUndoRule = {
                undos.incrementAndGet()
                state.value = state.value.copy(userDomainRules = emptyList())
                true
            }
        )
        ui.click("tab_logs")
        val decisionCountSuffix = localizedString(R.string.management_decision_count_summary, "", 4L).substringAfter(" · ")
        ui.scrollVisible("decision_event_summary_7", "blocked_events")
        assertTrue(ui.textIn(ui.requireNode("decision_event_summary_7")).contains(decisionCountSuffix))
        ui.capture("domain-before-allow.png")
        ui.clickVisible("allow_blocked_7", "blocked_events")
        ui.waitUntil { ui.findNode("allowed_rule_7") != null }
        assertNull(ui.findNode("allow_blocked_7"))
        assertTrue(
            "The historical decision must remain a block",
            ui.textIn(ui.requireNode("decision_event_7")).contains(localizedString(R.string.management_decision_blocked))
        )
        ui.capture("domain-after-allow.png")
        ui.clickText(localizedString(R.string.management_undo))
        ui.waitUntil { ui.findNode("allow_blocked_7")?.isEnabled == true }
        assertNull(ui.findNode("allowed_rule_7"))
        assertEquals(1, attempts.get())
        assertEquals(1, undos.get())
    }

    @Test
    fun serviceQueryIsVisibleWithoutAnInvalidExactAllowAction() {
        val state = mutableStateOf(DnsShieldUiState(
            blockedEvents = listOf(
                DnsDecisionEvent(9, "_sip._tcp.example.com", DnsDecision.BLOCK, DnsDecisionReason.USER_RULE, 1_000L)
            )
        ))
        render(state = state)
        ui.click("tab_logs")
        ui.scrollVisible("decision_event_summary_9", "blocked_events")
        assertTrue(ui.textIn(ui.requireNode("domain_log_text_9")).contains("_sip._tcp.example.com"))
        assertNull(ui.findNode("allow_blocked_9"))
    }

    @Test
    fun loggedDomainActionsHonorParentAllowAndMoreSpecificBlock() {
        val state = mutableStateOf(DnsShieldUiState(
            blockedEvents = listOf(
                DnsDecisionEvent(7, "ads.example.com", DnsDecision.BLOCK, DnsDecisionReason.USER_RULE, 1_000L),
                DnsDecisionEvent(8, "news.example.com", DnsDecision.BLOCK, DnsDecisionReason.PROTECTION_LIST, 1_000L)
            ),
            userDomainRules = listOf(
                UserDomainRuleEntity(domain = "example.com", action = "ALLOW", includeSubdomains = true),
                UserDomainRuleEntity(domain = "ads.example.com", action = "BLOCK", includeSubdomains = false)
            )
        ))
        render(state = state)
        ui.click("tab_logs")
        ui.scrollVisible("allow_blocked_7", "blocked_events")
        assertTrue(ui.requireNode("allow_blocked_7").isEnabled)
        ui.scrollVisible("allowed_rule_8", "blocked_events")
        assertNotNull(ui.requireNode("allowed_rule_8"))
        assertNull(ui.findNode("allow_blocked_8"))
    }

    @Test
    fun upstreamFailureOffersDiagnosticsAndKeepsTechnicalStatusInAdvancedDetails() {
        val state = mutableStateOf(DnsShieldUiState(
            isRunning = true,
            vpnLifecycleState = VpnLifecycleState.RUNNING,
            networkConnectivity = UnderlyingNetworkConnectivity.ONLINE,
            dnsTransportStatus = DnsTransportStatus.UNAVAILABLE_FALLBACK
        ))
        render(state = state)

        val expected = localizedString(R.string.dashboard_transport_status_unavailable_fallback)
        // The column can enter the viewport before its status text does.
        ui.scrollInSmallSteps("dns_transport_status", "control_center_list", listOf("rule_status_card")) {
            ui.textIn(it).contains(expected)
        }
        val mainStatus = ui.textIn(ui.requireNode("dns_transport_status"))
        assertTrue(mainStatus.contains(expected))
        assertFalse(mainStatus.contains("SERVFAIL"))
        assertFalse(mainStatus.contains("DoH"))
        ui.clickVisible("view_dns_diagnostics", "control_center_list")
        ui.waitUntil { ui.findNode("dns_diagnostics_card")?.isVisibleToUser == true }
        ui.clickVisible("toggle_advanced_diagnostics", "control_center_list")
        val technicalStatus = localizedString(
            R.string.dashboard_transport_latest_prefix,
            localizedString(R.string.dashboard_transport_technical_unavailable_fallback)
        )
        ui.scrollTextVisible(technicalStatus, "control_center_list")
        assertEquals(1, ui.countText(technicalStatus))
        ui.capture("upstream-failure-diagnostics.png")
    }

    @Test
    fun failedQueryOffersDiagnosticsWhileTransportRemainsAvailable() {
        val state = mutableStateOf(DnsShieldUiState(
            isRunning = true,
            vpnLifecycleState = VpnLifecycleState.RUNNING,
            networkConnectivity = UnderlyingNetworkConnectivity.ONLINE,
            dnsTransportStatus = DnsTransportStatus.SYSTEM
        ))
        render(state = state)

        ui.scrollVisible("dns_transport_status", "control_center_list")
        assertNull(ui.findNode("view_dns_diagnostics"))
        instrumentation.runOnMainSync {
            state.value = state.value.copy(diagnostics = DnsDiagnosticsSnapshot(failed = 1))
        }
        ui.clickVisible("view_dns_diagnostics", "control_center_list")
        ui.waitUntil { ui.findNode("dns_diagnostics_card")?.isVisibleToUser == true }
        ui.scrollVisible("toggle_advanced_diagnostics", "control_center_list")
    }

    @Test
    fun dnssecObservationShowsOnlyTheUpstreamClaimAndTransport() {
        val state = mutableStateOf(DnsShieldUiState(
            isRunning = true,
            vpnLifecycleState = VpnLifecycleState.RUNNING,
            dnsTransportStatus = DnsTransportStatus.ENCRYPTED_HTTPS,
            diagnostics = DnsDiagnosticsSnapshot(
                upstreamDnssec = DnsUpstreamDnssecObservation(
                    transport = DnsTransportStatus.ENCRYPTED_HTTPS,
                    authenticatedData = true
                )
            )
        ))
        render(state = state)
        ui.scrollVisible("dns_diagnostics_card", "control_center_list")
        ui.clickVisible("dns_diagnostics_card", "control_center_list")
        assertNull("DNSSEC details stay in advanced diagnostics", ui.findNode("dnssec_status"))
        ui.clickVisible("toggle_advanced_diagnostics", "control_center_list")
        ui.waitUntil {
            ui.findNode("toggle_advanced_diagnostics")?.let(ui::textIn)
                ?.contains(localizedString(R.string.dashboard_toggle_advanced_hide)) == true
        }
        ui.scrollInSmallSteps("dnssec_status", "control_center_list", emptyList())

        fun updateDnssecObservation(observation: DnsUpstreamDnssecObservation?) {
            instrumentation.runOnMainSync {
                state.value = state.value.copy(
                    diagnostics = state.value.diagnostics.copy(upstreamDnssec = observation)
                )
            }
        }
        fun assertDnssecStatus(expected: String) {
            ui.waitUntil { ui.findNode("dnssec_status")?.let(ui::textIn) == expected }
            assertEquals(expected, ui.textIn(ui.requireNode("dnssec_status")))
        }

        assertDnssecStatus(localizedString(R.string.dashboard_dnssec_doh_ad_set))
        updateDnssecObservation(DnsUpstreamDnssecObservation(DnsTransportStatus.PLAINTEXT_UDP, true))
        assertDnssecStatus(localizedString(R.string.dashboard_dnssec_plain_ad_set, localizedString(R.string.dashboard_dnssec_route_udp)))
        updateDnssecObservation(DnsUpstreamDnssecObservation(DnsTransportStatus.SYSTEM, true))
        assertDnssecStatus(localizedString(R.string.dashboard_dnssec_system_ad_set))
        updateDnssecObservation(DnsUpstreamDnssecObservation(DnsTransportStatus.PLAINTEXT_TCP, false))
        assertDnssecStatus(
            localizedString(R.string.dashboard_dnssec_ad_not_reported, localizedString(R.string.dashboard_dnssec_route_tcp))
        )
        updateDnssecObservation(null)
        ui.waitUntil { ui.findNode("dnssec_status") == null }
    }

    @Test
    fun runningProtectionCanPauseAndImmediatelyResumeBlocking() {
        val state = mutableStateOf(DnsShieldUiState(
            isRunning = true,
            vpnLifecycleState = VpnLifecycleState.RUNNING
        ))
        val toggles = AtomicInteger()
        render(state = state, onToggleBlockingPause = {
            toggles.incrementAndGet()
            val active = state.value.blockingPauseUntilElapsedRealtimeMillis
                ?.let { it > SystemClock.elapsedRealtime() } == true
            state.value = state.value.copy(
                blockingPauseUntilElapsedRealtimeMillis = if (active) null else SystemClock.elapsedRealtime() + 300_000L
            )
        })
        assertEquals(localizedString(R.string.dashboard_statistics_scope), ui.textIn(ui.requireNode("statistics_scope")))

        ui.clickVisible("blocking_pause_button", "control_center_list")
        ui.waitUntil { ui.findNode("blocking_pause_status") != null }
        val pauseStatus = ui.textIn(ui.requireNode("blocking_pause_status"))
        val samplePauseStatus = localizedString(R.string.dashboard_pause_time_remaining, "1:23")
        val pauseStatusPrefix = samplePauseStatus.substringBefore("1:23")
        val pauseStatusSuffix = samplePauseStatus.substringAfter("1:23")
        assertTrue(pauseStatus.startsWith(pauseStatusPrefix))
        assertTrue(pauseStatus.endsWith(pauseStatusSuffix))
        assertTrue(Regex("\\d+:\\d{2}").containsMatchIn(pauseStatus))
        assertTrue(ui.textIn(ui.requireNode("protection_status_label")).contains(localizedString(R.string.dashboard_status_blocking_paused)))
        assertTrue(ui.textIn(ui.requireNode("protection_header_status")).contains(localizedString(R.string.dashboard_status_blocking_paused)))
        assertTrue(ui.textIn(ui.requireNode("blocking_pause_button")).contains(localizedString(R.string.dashboard_pause_resume)))
        assertTrue(ui.textIn(ui.requireNode("protection_status_card")).contains(localizedString(R.string.dashboard_description_blocking_paused)))

        ui.clickVisible("blocking_pause_button", "control_center_list")
        ui.waitUntil {
            ui.findNode("blocking_pause_button")?.let(ui::textIn)?.contains(localizedString(R.string.dashboard_pause_five_minutes)) == true &&
                ui.findNode("blocking_pause_status") == null
        }
        assertTrue(ui.textIn(ui.requireNode("blocking_pause_button")).contains(localizedString(R.string.dashboard_pause_five_minutes)))
        assertEquals(2, toggles.get())
    }

    @Test
    fun runningProtectionTracksNetworkStatusWithoutChangingToggle() {
        val state = mutableStateOf(DnsShieldUiState(
            isRunning = true,
            vpnLifecycleState = VpnLifecycleState.RUNNING
        ))
        render(state = state)
        val states = listOf(
            UnderlyingNetworkConnectivity.UNKNOWN to localizedString(R.string.dashboard_status_checking_network),
            UnderlyingNetworkConnectivity.OFFLINE to localizedString(R.string.dashboard_status_waiting_network),
            UnderlyingNetworkConnectivity.CONNECTING to localizedString(R.string.dashboard_status_connecting_network),
            UnderlyingNetworkConnectivity.CAPTIVE_PORTAL to localizedString(R.string.dashboard_status_network_login),
            UnderlyingNetworkConnectivity.ONLINE to localizedString(R.string.dashboard_status_protected)
        )
        for ((network, label) in states) {
            instrumentation.runOnMainSync { state.value = state.value.copy(networkConnectivity = network) }
            try {
                ui.waitUntil { ui.textIn(ui.requireNode("protection_status_label")) == label }
            } catch (failure: AssertionError) {
                throw AssertionError(
                    "Network $network expected=$label; card=${ui.findNode("protection_status_label")?.let(ui::textIn)}; " +
                        "header=${ui.findNode("protection_header_status")?.let(ui::textIn)}", failure
                )
            }
            assertEquals(label, ui.textIn(ui.requireNode("protection_header_status")))
            assertTrue(ui.textIn(ui.requireNode("power_button")).contains(localizedString(R.string.dashboard_action_stop_protection)))
            if (network == UnderlyingNetworkConnectivity.OFFLINE) {
                assertEquals(localizedString(R.string.dashboard_description_offline), ui.textIn(ui.requireNode("protection_status_description")))
                ui.capture("network-offline.png")
            }
        }
        ui.capture("network-online.png")
        ui.scrollVisible("open_vpn_settings", "control_center_list")
        assertTrue(ui.textIn(ui.requireNode("open_vpn_settings")).contains(localizedString(R.string.dashboard_vpn_settings)))
    }

    @Test
    fun alwaysOnReminderRequiresDefinitelyDisabledStatus() {
        val state = mutableStateOf(DnsShieldUiState(
            isRunning = true,
            vpnLifecycleState = VpnLifecycleState.RUNNING,
            alwaysOnVpnEnabled = false
        ))
        render(state = state)

        ui.scrollInSmallSteps(
            "always_on_vpn_reminder_title", "control_center_list",
            listOf("always_on_vpn_dismiss", "rule_status_card", "dns_diagnostics_card")
        )
        assertEquals(localizedString(R.string.dashboard_always_on_title), ui.textIn(ui.requireNode("always_on_vpn_reminder_title")))

        instrumentation.runOnMainSync { state.value = state.value.copy(alwaysOnVpnEnabled = true) }
        ui.scrollVisible("open_vpn_settings", "control_center_list")
        assertNull("Enabled status must not show the reminder", ui.findNode("always_on_vpn_reminder"))

        instrumentation.runOnMainSync { state.value = state.value.copy(alwaysOnVpnEnabled = null) }
        ui.waitUntil { ui.findNode("always_on_vpn_reminder") == null }
    }

    @Test
    fun alwaysOnReminderAcknowledgesDismissalAndSettingsOpening() {
        val state = mutableStateOf(DnsShieldUiState(
            isRunning = true,
            vpnLifecycleState = VpnLifecycleState.RUNNING,
            alwaysOnVpnEnabled = false
        ))
        val acknowledgements = AtomicInteger()
        val settingsOpens = AtomicInteger()
        render(
            state = state,
            onAcknowledgeAlwaysOnVpnReminder = {
                acknowledgements.incrementAndGet()
                state.value = state.value.copy(alwaysOnVpnReminderAcknowledged = true)
            },
            onOpenVpnSettings = { settingsOpens.incrementAndGet() }
        )

        ui.clickVisible("always_on_vpn_open_settings", "control_center_list")
        ui.waitUntil { ui.findNode("always_on_vpn_reminder") == null }
        assertEquals(1, acknowledgements.get())
        assertEquals(1, settingsOpens.get())

        instrumentation.runOnMainSync {
            state.value = state.value.copy(alwaysOnVpnReminderAcknowledged = false)
        }
        ui.clickVisible("always_on_vpn_dismiss", "control_center_list")
        ui.waitUntil { ui.findNode("always_on_vpn_reminder") == null }
        assertEquals(2, acknowledgements.get())

        instrumentation.runOnMainSync { state.value = state.value.copy(alwaysOnVpnEnabled = true) }
        instrumentation.runOnMainSync { state.value = state.value.copy(alwaysOnVpnEnabled = false) }
        ui.scrollVisible("open_vpn_settings", "control_center_list")
        assertNull("An acknowledged reminder must stay dismissed", ui.findNode("always_on_vpn_reminder"))
    }

    @Test
    fun blocklistSourceDateIsVisibleWithoutOpeningDetails() {
        val status = RulePolicyStatus(
            source = RuleBlocklistSource.APK_BUNDLED,
            sourceName = "badmojr/1Hosts Lite",
            entryCount = 102_241,
            sourceDate = "2026-09-03"
        )
        render(state = mutableStateOf(DnsShieldUiState(rulePolicyStatus = status)))
        ui.scrollVisible("rule_status_card", "control_center_list")
        val summary = ui.textIn(ui.requireNode("rule_status_card"))
        assertTrue(summary.contains("102241"))
        assertTrue(summary.contains(localizedString(R.string.dashboard_source_date, "2026-09-03")))
        assertEquals("Source date must be in the collapsed summary", 0, ui.countText(localizedString(R.string.rule_policy_date, "2026-09-03")))
        ui.capture("blocklist-source-date.png")
    }

    @Test
    fun blocklistWithNoSourceDateShowsUnknownRatherThanAFabricatedDate() {
        render(state = mutableStateOf(DnsShieldUiState(rulePolicyStatus = RulePolicyStatus(
            source = RuleBlocklistSource.APK_BUNDLED,
            sourceName = "Test list",
            entryCount = 10
        ))))
        ui.scrollVisible("rule_status_card", "control_center_list")
        assertTrue(ui.textIn(ui.requireNode("rule_status_card")).contains(localizedString(R.string.dashboard_source_date_unknown)))
    }

    @Test
    fun serviceAppliedDnsIsSeparateFromSelectionAndHiddenAfterStopping() {
        val selected = server.copy(name = "Saved resolver")
        val state = mutableStateOf(DnsShieldUiState(
            vpnLifecycleState = VpnLifecycleState.RUNNING,
            networkConnectivity = UnderlyingNetworkConnectivity.ONLINE,
            activeDns = "Running resolver (1.1.1.1)",
            activeDnsServer = selected,
            dnsServers = listOf(selected)
        ))
        render(state = state)
        val afterSelectedDns = listOf("service_applied_dns", "rule_status_card")
        ui.scrollInSmallSteps("stat_active_dns", "control_center_list", afterSelectedDns)
        assertTrue(ui.textIn(ui.requireNode("stat_active_dns")).contains("Saved resolver"))
        ui.scrollInSmallSteps("service_applied_dns", "control_center_list", listOf("dns_transport_status", "rule_status_card"))
        assertTrue(ui.textIn(ui.requireNode("service_applied_dns")).contains("Running resolver (1.1.1.1)"))
        ui.capture("selected-and-applied-dns.png")
        instrumentation.runOnMainSync { state.value = state.value.copy(vpnLifecycleState = VpnLifecycleState.STOPPED) }
        ui.waitUntil { ui.findNode("service_applied_dns") == null }
        assertNull("A retained service value is not a running resolver after stop", ui.findNode("service_applied_dns"))
        assertNull("Last transport should not imply an active connection after stop", ui.findNode("dns_transport_status"))
        ui.scrollInSmallSteps("stat_active_dns", "control_center_list", afterSelectedDns)
        assertTrue(ui.textIn(ui.requireNode("stat_active_dns")).contains("Saved resolver"))
    }

    @Test
    fun privateBlocklistDoesNotClaimItUpdatesWithTheApp() {
        render(state = mutableStateOf(DnsShieldUiState(rulePolicyStatus = RulePolicyStatus(
            source = RuleBlocklistSource.PRIVATE_OVERRIDE,
            sourceName = "Device list",
            entryCount = 10
        ))))
        ui.clickVisible("rule_status_card", "control_center_list")
        ui.scrollInSmallSteps("rule_source_note", "control_center_list", listOf("dns_diagnostics_card"))
        assertEquals(localizedString(R.string.dashboard_rules_private_note), ui.textIn(ui.requireNode("rule_source_note")))
        assertEquals(0, ui.countText(localizedString(R.string.dashboard_rules_apk_note)))
    }

    @Test
    fun appLoadFailureOffersRetryAndKeepsTheSearchLabel() {
        val attempts = AtomicInteger()
        val state = mutableStateOf(DnsShieldUiState(appLoadError = "無法載入 App 清單，請再試一次。"))
        render(state = state, onRetryApps = {
            attempts.incrementAndGet()
            state.value = state.value.copy(appLoadError = null, isLoadingApps = true)
        })
        ui.click("tab_exempt")
        assertTrue(ui.textIn(ui.requireNode("app_load_error")).contains("無法載入 App 清單"))
        assertEquals(android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE, ui.requireNode("app_load_error").liveRegion)
        ui.clickVisible("retry_load_apps_button", "app_exempt_list")
        ui.waitUntil { attempts.get() == 1 && ui.findNode("retry_load_apps_button") == null }
        assertEquals(1, attempts.get())
        instrumentation.runOnMainSync {
            state.value = state.value.copy(
                isLoadingApps = false,
                filteredApps = listOf(AppInfo("test.calendar", "Calendar", false))
            )
        }
        ui.waitUntil { ui.findNode("checkbox_test.calendar") != null }
        assertNull(ui.findNode("app_load_error"))
        ui.setText("app_search_input", "Calendar")
        assertTrue(
            "Typed search must keep its field label",
            ui.textIn(ui.requireNode("app_search_input")).contains(localizedString(R.string.management_search_app_label))
        )
    }

    // The Boolean accessor is needed on the supported API 24-35 devices.
    @Test
    fun subdomainOptionExposesItsLabelAndToggleStateOnTheWholeRow() {
        render()
        ui.click("tab_domain_rules")
        ui.click("add_domain_rule_button")
        ui.scrollVisible("domain_rule_include_subdomains", "domain_rule_dialog_scroll")
        val option = ui.requireNode("domain_rule_include_subdomains")
        assertTrue(ui.textIn(option).contains(localizedString(R.string.management_include_subdomains)))
        assertTrue(option.isCheckable)
        assertFalse(option.checkedCompat)
        ui.click("domain_rule_include_subdomains")
        ui.waitUntil { ui.requireNode("domain_rule_include_subdomains").checkedCompat }
        assertTrue(ui.textIn(ui.requireNode("domain_rule_include_subdomains")).contains(localizedString(R.string.management_include_subdomains)))
        ui.capture("subdomain-labelled-switch.png")
    }

    @Test
    fun excludedAppWithoutLauncherEntryCanBeFoundAndRemoved() {
        val missing = AppInfo(
            packageName = "org.example.no_launcher",
            appName = "Saved app",
            isBypassed = true,
            hasLauncherEntry = false
        )
        val state = mutableStateOf(DnsShieldUiState(filteredApps = listOf(missing), infoCardVisible = false))
        val toggled = AtomicReference<Triple<String, String, Boolean>?>(null)
        render(state = state, onToggleApp = { packageName, appName, enabled ->
            toggled.set(Triple(packageName, appName, enabled))
            state.value = state.value.copy(filteredApps = emptyList())
        })
        ui.click("tab_exempt")

        val row = "checkbox_org.example.no_launcher"
        ui.waitUntil { ui.findNode(row) != null }
        assertTrue(ui.requireNode(row).checkedCompat)
        assertTrue(
            ui.textIn(ui.requireNode(row)).contains(
                localizedString(R.string.management_excluded_app_unavailable)
            )
        )
        ui.clickVisible(row, "app_exempt_list")
        ui.waitUntil { ui.findNode(row) == null && toggled.get() != null }

        assertEquals(Triple("org.example.no_launcher", "Saved app", false), toggled.get())
    }

    @Test
    fun longDomainKeepsMetadataAndAllowActionReachable() {
        val domain = "a-very-long-advertising-subdomain.with-another-long-label.for-layout-checks.example.com"
        val state = mutableStateOf(DnsShieldUiState(blockedEvents = listOf(
            DnsDecisionEvent(30, domain, DnsDecision.BLOCK, DnsDecisionReason.PROTECTION_LIST, 1_000L, recordCount = 9L)
        )))
        val rule = UserDomainRuleEntity(domain = domain, action = "ALLOW", includeSubdomains = false)
        render(state = state, onAllowDomain = {
            state.value = state.value.copy(userDomainRules = listOf(rule))
            DomainRuleUndoToken(domain, false, rule.revision, null)
        }, onUndoRule = {
            state.value = state.value.copy(userDomainRules = emptyList())
            true
        })
        ui.click("tab_logs")
        ui.scrollVisible("copy_domain_30", "blocked_events")
        assertTrue(ui.requireNode("copy_domain_30").isEnabled)
        assertTrue(ui.textIn(ui.requireNode("domain_log_text_30")).contains(domain))
        ui.scrollVisible("decision_event_summary_30", "blocked_events")
        val summary = ui.textIn(ui.requireNode("decision_event_summary_30"))
        assertTrue("Old events need a date, not only a clock time", summary.contains("1970/"))
        val mergedCountSuffix = localizedString(R.string.management_decision_count_summary, "", 9L).substringAfter(" · ")
        assertTrue("The count covers all merged records", summary.contains(mergedCountSuffix))
        ui.capture("long-domain-metadata.png")
        ui.clickVisible("allow_blocked_30", "blocked_events")
        ui.scrollVisible("allowed_rule_30", "blocked_events")
        assertTrue(ui.requireNode("allowed_rule_30").isVisibleToUser)
        assertNull(ui.findNode("allow_blocked_30"))
        ui.capture("long-domain-allowed.png")
        ui.clickText(localizedString(R.string.management_undo))
        ui.waitUntil { ui.findNode("allow_blocked_30")?.isEnabled == true }
    }

    @Test
    fun staleDeleteShowsConflictAndKeepsTheUpdatedRule() {
        val rule = UserDomainRuleEntity(domain = "updated.example.com", action = "BLOCK", includeSubdomains = false)
        val state = mutableStateOf(DnsShieldUiState(userDomainRules = listOf(rule)))
        render(state = state, onDeleteRule = { requested ->
            state.value = state.value.copy(userDomainRules = listOf(requested.copy(action = "ALLOW", revision = "new")))
            false
        })
        ui.click("tab_domain_rules")
        ui.scrollTextVisible(rule.domain, "domain_rules_list")
        ui.clickText(localizedString(R.string.management_domain_rule_delete_description, rule.domain))
        ui.clickText(localizedString(R.string.management_delete_rule))
        ui.waitUntil { ui.countText(localizedString(R.string.domain_rule_delete_conflict)) == 1 }
        ui.clickText(localizedString(R.string.management_cancel))
        ui.waitUntil { ui.countText(rule.domain) == 1 }
        assertEquals("ALLOW", state.value.userDomainRules.single().action)
    }

    @Test
    fun reloadFailureCanBeRetriedWithoutStoppingTheTunnel() {
        val current = mutableStateOf(DnsShieldUiState(
            vpnLifecycleState = VpnLifecycleState.RUNNING,
            rulePolicyStatus = RulePolicyStatus(reloadError = "read failed")
        ))
        render(state = current, onRetryRules = {
            current.value = current.value.copy(rulePolicyStatus = RulePolicyStatus())
        })
        ui.scrollVisible("retry_rule_reload", "control_center_list")
        ui.capture("retry-rule-reload.png")
        ui.click("retry_rule_reload")
        ui.waitUntil { ui.findNode("rule_policy_warning") == null }
        assertNull(current.value.rulePolicyStatus.reloadError)
        assertEquals(VpnLifecycleState.RUNNING, current.value.vpnLifecycleState)
    }

    private fun render(
        onRetryRules: () -> Unit = {},
        onAddDns: suspend (CustomDnsServerInput) -> String? = { null },
        onSelect: () -> Unit = {},
        onFallback: () -> Unit = {},
        onDismissResolverNotice: () -> Unit = {},
        onRetryApps: () -> Unit = {},
        onToggleApp: (String, String, Boolean) -> Unit = { _, _, _ -> },
        onDeleteRule: suspend (UserDomainRuleEntity) -> Boolean = { true },
        onSaveRule: suspend (String?) -> DomainRuleSaveResult = { DomainRuleSaveResult.Saved },
        state: MutableState<DnsShieldUiState>? = null,
        onAllowDomain: suspend (String) -> DomainRuleUndoToken = { error("Unused by this scenario") },
        onUndoRule: suspend (DomainRuleUndoToken) -> Boolean = { false },
        onAcknowledgeAlwaysOnVpnReminder: () -> Unit = {},
        onOpenVpnSettings: (() -> Unit)? = null,
        onToggleBlockingPause: () -> Unit = {}
    ) {
        val intent = Intent(instrumentation.targetContext, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
        val current = instrumentation.startActivitySync(intent) as MainActivity
        activity = current
        instrumentation.runOnMainSync {
            current.setContent {
                MyApplicationTheme {
                    Scaffold(modifier = Modifier.fillMaxSize()) { padding ->
                        DnsShieldScreen(
                            uiState = state?.value ?: DnsShieldUiState(dnsServers = listOf(server), activeDnsServer = server),
                            onToggleVpn = {},
                            onSelectDns = { onSelect() },
                            onAddCustomDns = onAddDns,
                            onDeleteDns = {},
                            onSetPlaintextFallback = { _, _ -> onFallback() },
                            onDismissResolverNotice = onDismissResolverNotice,
                            onSearchChange = { query -> state?.let { it.value = it.value.copy(appSearchQuery = query) } },
                            onToggleBypass = onToggleApp,
                            onInfoCardDismiss = {},
                            onInfoCardRestore = {},
                            onClearLogs = {},
                            onRestartVpn = {},
                            onLoadAppsIfNeeded = {},
                            onRetryLoadApps = onRetryApps,
                            onDomainRuleSearchChange = {},
                            onSaveDomainRule = { _, _, _, expectedRevision -> onSaveRule(expectedRevision) },
                            onDeleteDomainRule = onDeleteRule,
                            onRetryRules = onRetryRules,
                            onAllowBlockedDomain = onAllowDomain,
                            onUndoDomainRule = onUndoRule,
                            onAcknowledgeAlwaysOnVpnReminder = onAcknowledgeAlwaysOnVpnReminder,
                            onOpenVpnSettings = onOpenVpnSettings,
                            onToggleBlockingPause = onToggleBlockingPause,
                            modifier = Modifier.padding(padding)
                        )
                    }
                }
            }
        }
        ui.waitUntil { ui.findNode("tab_control") != null }
    }

    private fun localizedString(@StringRes resourceId: Int, vararg formatArgs: Any): String =
        instrumentation.targetContext.getString(resourceId, *formatArgs)
}
