package io.github.xiangwang2000.dnsshield.ui

import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Rect
import android.os.Bundle
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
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
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleSaveResult
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleUndoToken
import java.io.File
import io.github.xiangwang2000.dnsshield.ui.theme.MyApplicationTheme
import io.github.xiangwang2000.dnsshield.viewmodel.DnsShieldUiState
import kotlinx.coroutines.CompletableDeferred
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.atomic.AtomicInteger

// Test user actions through Android accessibility, independently of Compose internals.
@RunWith(AndroidJUnit4::class)
class DashboardUsabilityInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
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
        clickVisible("add_dns_button", "control_center_list")
        val fallbackSwitch = requireNode("dialog_plaintext_fallback_switch")
        assertTrue(fallbackSwitch.isCheckable)
        @Suppress("DEPRECATION")
        val plaintextEnabled = fallbackSwitch.isChecked
        assertFalse("A new resolver must use encrypted DNS by default", plaintextEnabled)
        setText("dialog_dns_name_input", "My resolver")
        setText("dialog_dns_primary_input", "8.8.8.8")
        click("dialog_confirm_button")
        waitUntil { attempts.get() == 1 }
        waitUntil { !requireNode("dialog_confirm_button").isEnabled }
        assertFalse("Saving must disable duplicate submission", requireNode("dialog_confirm_button").isEnabled)
        requireNode("dialog_confirm_button").performAction(AccessibilityNodeInfo.ACTION_CLICK)
        SystemClock.sleep(100)
        assertEquals(1, attempts.get())
        result.complete("這個名稱已存在，請換一個名稱。")
        waitUntil { findNode("dialog_dns_save_error") != null }
        assertTrue(textIn(requireNode("dialog_dns_save_error")).contains("名稱已存在"))
        assertTrue(textIn(requireNode("dialog_dns_name_input")).contains("My resolver"))
        assertTrue(requireNode("dialog_confirm_button").isEnabled)
    }

    @Test
    fun customDnsFormAcceptsIpv6PrimaryAndBackupAddresses() {
        val attempts = AtomicInteger()
        val result = CompletableDeferred<String?>()
        val primaryIpv6 = "2001:4860:4860::8888"
        val secondaryIpv6 = "2606:4700:4700::1001"
        render(onAddDns = { attempts.incrementAndGet(); result.await() })
        clickVisible("add_dns_button", "control_center_list")
        setText("dialog_dns_name_input", "IPv6 resolver")
        scrollFormFieldIntoView("dialog_dns_primary_input", "dialog_dns_form")
        setText("dialog_dns_primary_input", primaryIpv6)
        assertTrue(textIn(requireNode("dialog_dns_primary_input")).contains(primaryIpv6))
        scrollFormFieldIntoView("dialog_dns_secondary_input", "dialog_dns_form")
        setText("dialog_dns_secondary_input", secondaryIpv6)
        assertTrue(textIn(requireNode("dialog_dns_secondary_input")).contains(secondaryIpv6))
        capture("ipv6-resolver-form.png")
        click("dialog_confirm_button")

        waitUntil { attempts.get() == 1 }
        assertNull(findNode("dialog_dns_save_error"))
        result.complete(null)
        waitUntil { findNode("dialog_confirm_button") == null }
        assertEquals(1, attempts.get())
    }

    // The Boolean accessor is needed on the supported API 24-35 devices.
    @Suppress("DEPRECATION")
    @Test
    fun resolverSelectionAndFallbackHaveSeparateActions() {
        val selections = AtomicInteger()
        val fallbackChanges = AtomicInteger()
        render(onSelect = { selections.incrementAndGet() }, onFallback = { fallbackChanges.incrementAndGet() })
        assertNull("Resolver choices start collapsed", findNode("dns_server_card_1"))
        assertTrue(textIn(requireNode("toggle_dns_resolver_list")).contains(localizedString(R.string.dashboard_change_resolver)))
        clickVisible("toggle_dns_resolver_list", "control_center_list")
        scrollVisible("dns_server_card_1", "control_center_list")
        clickVisible("dns_plaintext_fallback_1", "control_center_list")
        waitUntil { fallbackChanges.get() == 1 }
        assertEquals(0, selections.get())
        clickVisible("select_dns_1", "control_center_list")
        waitUntil { selections.get() == 1 }
        assertEquals(1, fallbackChanges.get())
        assertTrue("Selection must expose native radio state", requireNode("select_dns_1").let { it.isCheckable && it.isChecked })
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

        clickVisible("toggle_dns_resolver_list", "control_center_list")
        val fallbackTag = "dns_plaintext_fallback_${activeResolver.id}"
        clickVisible(fallbackTag, "control_center_list")
        waitUntil {
            fallbackAttempts.get() == 1 && findNode("resolver_notice")?.let { node ->
                node.isVisibleToUser && textIn(node).contains(failureMessage)
            } == true
        }
        assertTrue("Showing the notice must not scroll to the top", findNode("protection_status_card")?.isVisibleToUser != true)

        click("resolver_notice_dismiss")
        waitUntil { findNode("resolver_notice")?.isVisibleToUser != true }
        assertTrue("Dismissing the notice must not move the resolver list", requireNode(fallbackTag).isVisibleToUser)
        clickVisible(fallbackTag, "control_center_list")
        waitUntil {
            fallbackAttempts.get() == 2 && findNode("resolver_notice")?.let { node ->
                node.isVisibleToUser && textIn(node).contains(failureMessage)
            } == true
        }
        assertTrue("A repeated failure must not scroll to the top", findNode("protection_status_card")?.isVisibleToUser != true)
    }

    @Test
    fun domainRuleSaveCannotRepeatAndFailureKeepsInput() {
        val attempts = AtomicInteger()
        val result = CompletableDeferred<DomainRuleSaveResult>()
        render(onSaveRule = { attempts.incrementAndGet(); result.await() })
        click("tab_domain_rules")
        click("add_domain_rule_button")
        setText("domain_rule_input", "example.com")
        click("save_domain_rule_button")
        waitUntil { attempts.get() == 1 }
        waitUntil { !requireNode("save_domain_rule_button").isEnabled }
        assertFalse(requireNode("save_domain_rule_button").isEnabled)
        result.complete(DomainRuleSaveResult.ValidationError("規則無法儲存，請稍後再試。"))
        waitUntil { requireNode("save_domain_rule_button").isEnabled }
        assertTrue(textIn(requireNode("domain_rule_input")).contains("example.com"))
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
        click("tab_domain_rules")
        click("add_domain_rule_button")
        setText("domain_rule_input", "example.com")
        click("save_domain_rule_button")
        val existingConflict = localizedString(
            R.string.management_existing_rule_conflict,
            "example.com",
            localizedString(R.string.management_domain_action_block),
            localizedString(R.string.management_domain_only)
        )
        waitUntil { countText(existingConflict) == 1 }
        assertEquals(1, attempts.get())
        click("confirm_replace_domain_rule_button")
        waitUntil { findNode("confirm_replace_domain_rule_button") == null }
        assertEquals(2, attempts.get())
        assertEquals(listOf(null, "existing-revision"), revisions)
    }

    @Test
    fun sharedDohEndpointIsShownOnce() {
        render()
        clickVisible("toggle_dns_resolver_list", "control_center_list")
        clickVisible("dns_endpoint_details_1", "control_center_list")
        val endpointUrl = "https://dns.google/dns-query"
        val endpoint = localizedString(R.string.dashboard_doh_endpoint, endpointUrl)
        waitUntil { countText(endpoint) == 1 }
        assertEquals(0, countText(localizedString(R.string.dashboard_primary_doh_endpoint, endpointUrl)))
        assertEquals(0, countText(localizedString(R.string.dashboard_backup_doh_endpoint, endpointUrl)))
        assertEquals(1, countText(localizedString(R.string.dashboard_shared_doh)))
        capture("shared-doh.png")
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
        click("tab_logs")
        val decisionCountSuffix = localizedString(R.string.management_decision_count_summary, "", 4L).substringAfter(" · ")
        assertTrue(textIn(requireNode("decision_event_summary_7")).contains(decisionCountSuffix))
        capture("domain-before-allow.png")
        click("allow_blocked_7")
        waitUntil { findNode("allowed_rule_7") != null }
        assertNull(findNode("allow_blocked_7"))
        assertTrue(
            "The historical decision must remain a block",
            textIn(requireNode("decision_event_7")).contains(localizedString(R.string.management_decision_blocked))
        )
        capture("domain-after-allow.png")
        clickText(localizedString(R.string.management_undo))
        waitUntil { findNode("allow_blocked_7")?.isEnabled == true }
        assertNull(findNode("allowed_rule_7"))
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
        click("tab_logs")
        scrollVisible("decision_event_summary_9", "blocked_events")
        assertTrue(textIn(requireNode("domain_log_text_9")).contains("_sip._tcp.example.com"))
        assertNull(findNode("allow_blocked_9"))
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
        click("tab_logs")
        scrollVisible("allow_blocked_7", "blocked_events")
        assertTrue(requireNode("allow_blocked_7").isEnabled)
        scrollVisible("allowed_rule_8", "blocked_events")
        assertNotNull(requireNode("allowed_rule_8"))
        assertNull(findNode("allow_blocked_8"))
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

        scrollVisible("dns_transport_status", "control_center_list")
        val mainStatus = textIn(requireNode("dns_transport_status"))
        assertTrue(mainStatus.contains(localizedString(R.string.dashboard_transport_status_unavailable_fallback)))
        assertFalse(mainStatus.contains("SERVFAIL"))
        assertFalse(mainStatus.contains("DoH"))
        clickVisible("view_dns_diagnostics", "control_center_list")
        waitUntil { findNode("dns_diagnostics_card")?.isVisibleToUser == true }
        clickVisible("toggle_advanced_diagnostics", "control_center_list")
        val technicalStatus = localizedString(
            R.string.dashboard_transport_latest_prefix,
            localizedString(R.string.dashboard_transport_technical_unavailable_fallback)
        )
        scrollTextVisible(technicalStatus, "control_center_list")
        assertEquals(1, countText(technicalStatus))
        capture("upstream-failure-diagnostics.png")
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

        scrollVisible("dns_transport_status", "control_center_list")
        assertNull(findNode("view_dns_diagnostics"))
        instrumentation.runOnMainSync {
            state.value = state.value.copy(diagnostics = DnsDiagnosticsSnapshot(failed = 1))
        }
        clickVisible("view_dns_diagnostics", "control_center_list")
        waitUntil { findNode("dns_diagnostics_card")?.isVisibleToUser == true }
        scrollVisible("toggle_advanced_diagnostics", "control_center_list")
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
        scrollVisible("dns_diagnostics_card", "control_center_list")
        clickVisible("dns_diagnostics_card", "control_center_list")
        assertNull("DNSSEC details stay in advanced diagnostics", findNode("dnssec_status"))
        clickVisible("toggle_advanced_diagnostics", "control_center_list")
        scrollInSmallSteps("dnssec_status", "control_center_list", emptyList())

        fun updateDnssecObservation(observation: DnsUpstreamDnssecObservation?) {
            instrumentation.runOnMainSync {
                state.value = state.value.copy(
                    diagnostics = state.value.diagnostics.copy(upstreamDnssec = observation)
                )
            }
        }
        fun assertDnssecStatus(expected: String) {
            waitUntil { findNode("dnssec_status")?.let(::textIn) == expected }
            assertEquals(expected, textIn(requireNode("dnssec_status")))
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
        waitUntil { findNode("dnssec_status") == null }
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
        assertEquals(localizedString(R.string.dashboard_statistics_scope), textIn(requireNode("statistics_scope")))

        clickVisible("blocking_pause_button", "control_center_list")
        waitUntil { findNode("blocking_pause_status") != null }
        val pauseStatus = textIn(requireNode("blocking_pause_status"))
        val samplePauseStatus = localizedString(R.string.dashboard_pause_time_remaining, "1:23")
        val pauseStatusPrefix = samplePauseStatus.substringBefore("1:23")
        val pauseStatusSuffix = samplePauseStatus.substringAfter("1:23")
        assertTrue(pauseStatus.startsWith(pauseStatusPrefix))
        assertTrue(pauseStatus.endsWith(pauseStatusSuffix))
        assertTrue(Regex("\\d+:\\d{2}").containsMatchIn(pauseStatus))
        assertTrue(textIn(requireNode("protection_status_label")).contains(localizedString(R.string.dashboard_status_blocking_paused)))
        assertTrue(textIn(requireNode("protection_header_status")).contains(localizedString(R.string.dashboard_status_blocking_paused)))
        assertTrue(textIn(requireNode("blocking_pause_button")).contains(localizedString(R.string.dashboard_pause_resume)))
        assertTrue(textIn(requireNode("protection_status_card")).contains(localizedString(R.string.dashboard_description_blocking_paused)))

        clickVisible("blocking_pause_button", "control_center_list")
        waitUntil {
            findNode("blocking_pause_button")?.let(::textIn)?.contains(localizedString(R.string.dashboard_pause_five_minutes)) == true &&
                findNode("blocking_pause_status") == null
        }
        assertTrue(textIn(requireNode("blocking_pause_button")).contains(localizedString(R.string.dashboard_pause_five_minutes)))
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
                waitUntil { textIn(requireNode("protection_status_label")) == label }
            } catch (failure: AssertionError) {
                throw AssertionError(
                    "Network $network expected=$label; card=${findNode("protection_status_label")?.let(::textIn)}; " +
                        "header=${findNode("protection_header_status")?.let(::textIn)}", failure
                )
            }
            assertEquals(label, textIn(requireNode("protection_header_status")))
            assertTrue(textIn(requireNode("power_button")).contains(localizedString(R.string.dashboard_action_stop_protection)))
            if (network == UnderlyingNetworkConnectivity.OFFLINE) {
                assertEquals(localizedString(R.string.dashboard_description_offline), textIn(requireNode("protection_status_description")))
                capture("network-offline.png")
            }
        }
        capture("network-online.png")
        scrollVisible("open_vpn_settings", "control_center_list")
        assertTrue(textIn(requireNode("open_vpn_settings")).contains(localizedString(R.string.dashboard_vpn_settings)))
    }

    @Test
    fun alwaysOnReminderRequiresDefinitelyDisabledStatus() {
        val state = mutableStateOf(DnsShieldUiState(
            isRunning = true,
            vpnLifecycleState = VpnLifecycleState.RUNNING,
            alwaysOnVpnEnabled = false
        ))
        render(state = state)

        scrollInSmallSteps(
            "always_on_vpn_reminder_title", "control_center_list",
            listOf("always_on_vpn_dismiss", "rule_status_card", "dns_diagnostics_card")
        )
        assertEquals(localizedString(R.string.dashboard_always_on_title), textIn(requireNode("always_on_vpn_reminder_title")))

        instrumentation.runOnMainSync { state.value = state.value.copy(alwaysOnVpnEnabled = true) }
        scrollVisible("open_vpn_settings", "control_center_list")
        assertNull("Enabled status must not show the reminder", findNode("always_on_vpn_reminder"))

        instrumentation.runOnMainSync { state.value = state.value.copy(alwaysOnVpnEnabled = null) }
        waitUntil { findNode("always_on_vpn_reminder") == null }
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

        clickVisible("always_on_vpn_open_settings", "control_center_list")
        waitUntil { findNode("always_on_vpn_reminder") == null }
        assertEquals(1, acknowledgements.get())
        assertEquals(1, settingsOpens.get())

        instrumentation.runOnMainSync {
            state.value = state.value.copy(alwaysOnVpnReminderAcknowledged = false)
        }
        clickVisible("always_on_vpn_dismiss", "control_center_list")
        waitUntil { findNode("always_on_vpn_reminder") == null }
        assertEquals(2, acknowledgements.get())

        instrumentation.runOnMainSync { state.value = state.value.copy(alwaysOnVpnEnabled = true) }
        instrumentation.runOnMainSync { state.value = state.value.copy(alwaysOnVpnEnabled = false) }
        scrollVisible("open_vpn_settings", "control_center_list")
        assertNull("An acknowledged reminder must stay dismissed", findNode("always_on_vpn_reminder"))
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
        scrollVisible("rule_status_card", "control_center_list")
        val summary = textIn(requireNode("rule_status_card"))
        assertTrue(summary.contains("102241"))
        assertTrue(summary.contains(localizedString(R.string.dashboard_source_date, "2026-09-03")))
        assertEquals("Source date must be in the collapsed summary", 0, countText(localizedString(R.string.rule_policy_date, "2026-09-03")))
        capture("blocklist-source-date.png")
    }

    @Test
    fun blocklistWithNoSourceDateShowsUnknownRatherThanAFabricatedDate() {
        render(state = mutableStateOf(DnsShieldUiState(rulePolicyStatus = RulePolicyStatus(
            source = RuleBlocklistSource.APK_BUNDLED,
            sourceName = "Test list",
            entryCount = 10
        ))))
        scrollVisible("rule_status_card", "control_center_list")
        assertTrue(textIn(requireNode("rule_status_card")).contains(localizedString(R.string.dashboard_source_date_unknown)))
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
        scrollInSmallSteps("stat_active_dns", "control_center_list", afterSelectedDns)
        assertTrue(textIn(requireNode("stat_active_dns")).contains("Saved resolver"))
        scrollInSmallSteps("service_applied_dns", "control_center_list", listOf("dns_transport_status", "rule_status_card"))
        assertTrue(textIn(requireNode("service_applied_dns")).contains("Running resolver (1.1.1.1)"))
        capture("selected-and-applied-dns.png")
        instrumentation.runOnMainSync { state.value = state.value.copy(vpnLifecycleState = VpnLifecycleState.STOPPED) }
        waitUntil { findNode("service_applied_dns") == null }
        assertNull("A retained service value is not a running resolver after stop", findNode("service_applied_dns"))
        assertNull("Last transport should not imply an active connection after stop", findNode("dns_transport_status"))
        scrollInSmallSteps("stat_active_dns", "control_center_list", afterSelectedDns)
        assertTrue(textIn(requireNode("stat_active_dns")).contains("Saved resolver"))
    }

    @Test
    fun privateBlocklistDoesNotClaimItUpdatesWithTheApp() {
        render(state = mutableStateOf(DnsShieldUiState(rulePolicyStatus = RulePolicyStatus(
            source = RuleBlocklistSource.PRIVATE_OVERRIDE,
            sourceName = "Device list",
            entryCount = 10
        ))))
        clickVisible("rule_status_card", "control_center_list")
        scrollVisible("rule_source_note", "control_center_list")
        assertEquals(localizedString(R.string.dashboard_rules_private_note), textIn(requireNode("rule_source_note")))
        assertEquals(0, countText(localizedString(R.string.dashboard_rules_apk_note)))
    }

    @Test
    fun appLoadFailureOffersRetryAndKeepsTheSearchLabel() {
        val attempts = AtomicInteger()
        val state = mutableStateOf(DnsShieldUiState(appLoadError = "無法載入 App 清單，請再試一次。"))
        render(state = state, onRetryApps = {
            attempts.incrementAndGet()
            state.value = state.value.copy(appLoadError = null, isLoadingApps = true)
        })
        click("tab_exempt")
        assertTrue(textIn(requireNode("app_load_error")).contains("無法載入 App 清單"))
        assertEquals(android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE, requireNode("app_load_error").liveRegion)
        clickVisible("retry_load_apps_button", "app_exempt_list")
        waitUntil { attempts.get() == 1 && findNode("retry_load_apps_button") == null }
        assertEquals(1, attempts.get())
        instrumentation.runOnMainSync {
            state.value = state.value.copy(
                isLoadingApps = false,
                filteredApps = listOf(AppInfo("test.calendar", "Calendar", false))
            )
        }
        waitUntil { findNode("checkbox_test.calendar") != null }
        assertNull(findNode("app_load_error"))
        setText("app_search_input", "Calendar")
        assertTrue(
            "Typed search must keep its field label",
            textIn(requireNode("app_search_input")).contains(localizedString(R.string.management_search_app_label))
        )
    }

    // The Boolean accessor is needed on the supported API 24-35 devices.
    @Suppress("DEPRECATION")
    @Test
    fun subdomainOptionExposesItsLabelAndToggleStateOnTheWholeRow() {
        render()
        click("tab_domain_rules")
        click("add_domain_rule_button")
        scrollVisible("domain_rule_include_subdomains", "domain_rule_dialog_scroll")
        val option = requireNode("domain_rule_include_subdomains")
        assertTrue(textIn(option).contains(localizedString(R.string.management_include_subdomains)))
        assertTrue(option.isCheckable)
        assertFalse(option.isChecked)
        click("domain_rule_include_subdomains")
        waitUntil { requireNode("domain_rule_include_subdomains").isChecked }
        assertTrue(textIn(requireNode("domain_rule_include_subdomains")).contains(localizedString(R.string.management_include_subdomains)))
        capture("subdomain-labelled-switch.png")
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
        click("tab_logs")
        scrollVisible("copy_domain_30", "blocked_events")
        assertTrue(requireNode("copy_domain_30").isEnabled)
        assertTrue(textIn(requireNode("domain_log_text_30")).contains(domain))
        scrollVisible("decision_event_summary_30", "blocked_events")
        val summary = textIn(requireNode("decision_event_summary_30"))
        assertTrue("Old events need a date, not only a clock time", summary.contains("1970/"))
        val mergedCountSuffix = localizedString(R.string.management_decision_count_summary, "", 9L).substringAfter(" · ")
        assertTrue("The count covers all merged records", summary.contains(mergedCountSuffix))
        capture("long-domain-metadata.png")
        clickVisible("allow_blocked_30", "blocked_events")
        scrollVisible("allowed_rule_30", "blocked_events")
        assertTrue(requireNode("allowed_rule_30").isVisibleToUser)
        assertNull(findNode("allow_blocked_30"))
        capture("long-domain-allowed.png")
        clickText(localizedString(R.string.management_undo))
        waitUntil { findNode("allow_blocked_30")?.isEnabled == true }
    }

    private fun render(
        onAddDns: suspend () -> String? = { null },
        onSelect: () -> Unit = {},
        onFallback: () -> Unit = {},
        onDismissResolverNotice: () -> Unit = {},
        onRetryApps: () -> Unit = {},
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
                            onAddCustomDns = { _, _, _, _, _, _, _, _ -> onAddDns() },
                            onDeleteDns = {},
                            onSetPlaintextFallback = { _, _ -> onFallback() },
                            onDismissResolverNotice = onDismissResolverNotice,
                            onSearchChange = { query -> state?.let { it.value = it.value.copy(appSearchQuery = query) } },
                            onToggleBypass = { _, _, _ -> },
                            onInfoCardDismiss = {},
                            onInfoCardRestore = {},
                            onClearLogs = {},
                            onRestartVpn = {},
                            onLoadAppsIfNeeded = {},
                            onRetryLoadApps = onRetryApps,
                            onDomainRuleSearchChange = {},
                            onSaveDomainRule = { _, _, _, expectedRevision -> onSaveRule(expectedRevision) },
                            onDeleteDomainRule = {},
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
        waitUntil { findNode("tab_control") != null }
    }

    private fun localizedString(@StringRes resourceId: Int, vararg formatArgs: Any): String =
        instrumentation.targetContext.getString(resourceId, *formatArgs)

    private fun capture(name: String) {
        val directory = File(instrumentation.targetContext.getExternalFilesDir(null), "ui-checks-20261029")
        check(directory.isDirectory || directory.mkdirs())
        val screenshot = requireNotNull(instrumentation.uiAutomation.takeScreenshot())
        try {
            File(directory, name).outputStream().use { assertTrue(screenshot.compress(Bitmap.CompressFormat.PNG, 100, it)) }
        } finally {
            screenshot.recycle()
        }
    }

    private fun countText(text: String): Int {
        val root = instrumentation.uiAutomation.rootInActiveWindow ?: return 0
        fun count(node: AccessibilityNodeInfo): Int =
            (if (node.text?.toString() == text) 1 else 0) +
                (0 until node.childCount).sumOf { index -> node.getChild(index)?.let { count(it) } ?: 0 }
        return count(root)
    }

    private fun clickText(text: String) {
        fun find(node: AccessibilityNodeInfo): AccessibilityNodeInfo? {
            if (node.text?.toString() == text) {
                var target: AccessibilityNodeInfo? = node
                while (target != null && !target.isClickable) target = target.parent
                return target
            }
            for (index in 0 until node.childCount) {
                node.getChild(index)?.let { child -> find(child)?.let { return it } }
            }
            return null
        }
        waitUntil { instrumentation.uiAutomation.rootInActiveWindow?.let { find(it) } != null }
        val node = requireNotNull(instrumentation.uiAutomation.rootInActiveWindow?.let { find(it) })
        assertTrue(node.performAction(AccessibilityNodeInfo.ACTION_CLICK))
    }

    private fun setText(tag: String, value: String) {
        val arguments = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, value)
        }
        assertTrue("Cannot enter text in $tag", requireNode(tag).performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, arguments))
        waitUntil { textIn(requireNode(tag)).contains(value) }
    }

    private fun click(tag: String) {
        assertTrue("Cannot click $tag", requireNode(tag).performAction(AccessibilityNodeInfo.ACTION_CLICK))
        SystemClock.sleep(150)
    }

    private fun clickVisible(tag: String, scrollTag: String) {
        scrollVisible(tag, scrollTag) { node -> node.performAction(AccessibilityNodeInfo.ACTION_CLICK) }
    }

    private fun scrollTextVisible(text: String, scrollTag: String) {
        val deadline = SystemClock.uptimeMillis() + 7000
        while (SystemClock.uptimeMillis() < deadline) {
            if (textVisible(text)) return
            requireNode(scrollTag).performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)
            SystemClock.sleep(100)
        }
        dumpFailure("cannot-reach-text")
        fail("Cannot reach text in " + scrollTag)
    }

    private fun textVisible(text: String): Boolean {
        val root = instrumentation.uiAutomation.rootInActiveWindow ?: return false
        fun find(node: AccessibilityNodeInfo): Boolean =
            (node.text?.toString() == text && node.isVisibleToUser) ||
                (0 until node.childCount).any { index -> node.getChild(index)?.let(::find) == true }
        return find(root)
    }

    private fun scrollVisible(
        tag: String,
        scrollTag: String,
        onVisible: (AccessibilityNodeInfo) -> Boolean = { true }
    ) {
        val deadline = SystemClock.uptimeMillis() + 7000
        while (SystemClock.uptimeMillis() < deadline) {
            val target = findNode(tag)
            if (target?.isVisibleToUser == true) {
                if (onVisible(target)) return
            } else {
                // Accessibility scrolling is asynchronous; a rejected repeat must not reverse it.
                requireNode(scrollTag).performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)
            }
            SystemClock.sleep(100)
        }
        dumpFailure("cannot-reach-" + tag)
        fail("Cannot reach " + tag + " in " + scrollTag)
    }

    private fun scrollFormFieldIntoView(tag: String, scrollTag: String) {
        scrollInSmallSteps(
            tag, scrollTag, listOf(
                "dialog_dns_doh_input", "dialog_dns_bootstrap_input",
                "dialog_dns_secondary_doh_input", "dialog_dns_secondary_bootstrap_input"
            )
        )
    }

    private fun scrollInSmallSteps(tag: String, scrollTag: String, followingTags: List<String>) {
        val deadline = SystemClock.uptimeMillis() + 10_000
        while (SystemClock.uptimeMillis() < deadline) {
            if (findNode(tag)?.isVisibleToUser == true) return
            val bounds = Rect().also { requireNode(scrollTag).getBoundsInScreen(it) }
            val step = minOf(100, bounds.height() / 4).coerceAtLeast(1)
            val x = (bounds.left + 8).toFloat()
            val startY = bounds.centerY().toFloat()
            // A later item is visible when the target has scrolled above the viewport.
            val passed = followingTags.any { findNode(it)?.isVisibleToUser == true }
            val endY = startY + if (passed) step else -step
            val downTime = SystemClock.uptimeMillis()
            fun send(action: Int, y: Float) {
                val event = MotionEvent.obtain(downTime, SystemClock.uptimeMillis(), action, x, y, 0)
                    .apply { source = InputDevice.SOURCE_TOUCHSCREEN }
                try { instrumentation.sendPointerSync(event) } finally { event.recycle() }
            }
            send(MotionEvent.ACTION_DOWN, startY)
            repeat(5) { index ->
                send(MotionEvent.ACTION_MOVE, startY + (endY - startY) * ((index + 1) / 5f))
                SystemClock.sleep(45)
            }
            // Give the velocity tracker a stationary move before releasing the drag.
            send(MotionEvent.ACTION_MOVE, endY)
            SystemClock.sleep(70)
            send(MotionEvent.ACTION_UP, endY)
            SystemClock.sleep(150)
        }
        dumpFailure("cannot-reach-" + tag)
        fail("Cannot reach " + tag + " in " + scrollTag)
    }

    private fun findNode(tag: String): AccessibilityNodeInfo? {
        val root = instrumentation.uiAutomation.rootInActiveWindow ?: return null
        fun find(node: AccessibilityNodeInfo): AccessibilityNodeInfo? {
            if (node.viewIdResourceName == tag) {
                // UiAutomation can retain a pre-update snapshot after taking a screenshot.
                return node.takeIf { it.refresh() }
            }
            for (index in 0 until node.childCount) {
                node.getChild(index)?.let { find(it)?.let { found -> return found } }
            }
            return null
        }
        return find(root)
    }

    private fun requireNode(tag: String): AccessibilityNodeInfo {
        waitUntil { findNode(tag) != null }
        return findNode(tag) ?: throw AssertionError("Missing accessible UI node: $tag")
    }

    private fun textIn(node: AccessibilityNodeInfo): String = buildString {
        // Refresh descendants too because the cached text can survive recomposition.
        if (!node.refresh()) return@buildString
        node.text?.let { append(it) }
        for (index in 0 until node.childCount) node.getChild(index)?.let { append(textIn(it)) }
    }

    private fun waitUntil(condition: () -> Boolean) {
        val deadline = SystemClock.uptimeMillis() + 7000
        while (SystemClock.uptimeMillis() < deadline) {
            if (condition()) return
            SystemClock.sleep(100)
        }
        val succeeded = condition()
        if (!succeeded) dumpFailure("timed-out-" + SystemClock.uptimeMillis())
        assertTrue("UI condition timed out", succeeded)
    }

    private fun dumpFailure(name: String) {
        val directory = File(instrumentation.targetContext.getExternalFilesDir(null), "ui-checks-20261029")
        check(directory.isDirectory || directory.mkdirs())
        val tree = buildString {
            fun visit(node: AccessibilityNodeInfo, depth: Int) {
                append("  ".repeat(depth)).append(node.viewIdResourceName).append(" | ")
                    .append(node.className).append(" | visible=").append(node.isVisibleToUser)
                    .append(" | clickable=").append(node.isClickable).append(" | text=").append(node.text).append('\n')
                for (index in 0 until node.childCount) node.getChild(index)?.let { visit(it, depth + 1) }
            }
            instrumentation.uiAutomation.rootInActiveWindow?.let { visit(it, 0) }
        }
        File(directory, name + ".txt").writeText(tree)
        capture(name + ".png")
    }
}
