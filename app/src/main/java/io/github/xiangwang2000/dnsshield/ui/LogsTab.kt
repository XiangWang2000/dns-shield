package io.github.xiangwang2000.dnsshield.ui

import android.content.ClipData
import android.os.Build
import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRule
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleMatcher
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.service.DnsDecision
import io.github.xiangwang2000.dnsshield.service.DnsDecisionEvent
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextPrimary
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextSecondary
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleUndoToken
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

private enum class DomainLogFilter { ALL, BLOCKED, ALLOWED }

@Composable
fun LogsTab(
    logs: List<String>,
    blockedEvents: List<DnsDecisionEvent>,
    onClearLogs: () -> Unit,
    onAllowBlockedDomain: suspend (String) -> DomainRuleUndoToken,
    onUndoDomainRule: suspend (DomainRuleUndoToken) -> Boolean,
    userDomainRules: List<UserDomainRuleEntity> = emptyList()
) {
    var showTechnicalLogs by rememberSaveable { mutableStateOf(false) }
    var pendingAllowDomains by remember { mutableStateOf<Set<String>>(emptySet()) }
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val locale = LocalConfiguration.current.locales[0]
    var domainSearchQuery by rememberSaveable { mutableStateOf("") }
    var selectedDomainFilter by rememberSaveable { mutableStateOf(DomainLogFilter.ALL) }
    val clipboard = LocalClipboard.current
    val context = LocalContext.current
    val localizedResources = LocalResources.current
    val searchTerm = domainSearchQuery.trim()
    val filteredEvents = remember(blockedEvents, searchTerm, selectedDomainFilter) {
        blockedEvents.filter { event ->
            (searchTerm.isEmpty() || event.domain.contains(searchTerm, ignoreCase = true)) &&
                (
                    when (selectedDomainFilter) {
                        DomainLogFilter.ALL -> true
                        DomainLogFilter.BLOCKED -> event.decision == DnsDecision.BLOCK
                        DomainLogFilter.ALLOWED -> event.decision == DnsDecision.ALLOW
                    }
                    )
        }
    }
    val ruleMatcher = remember(userDomainRules) {
        UserDomainRuleMatcher(userDomainRules.mapNotNull { rule ->
            val action = when (rule.action) {
                DomainRuleAction.ALLOW.name -> DomainRuleAction.ALLOW
                DomainRuleAction.BLOCK.name -> DomainRuleAction.BLOCK
                else -> return@mapNotNull null
            }
            UserDomainRule(rule.domain, action, rule.includeSubdomains)
        })
    }
    val handleCopyDomain: (String) -> Unit = { domain ->
        scope.launch {
            try {
                clipboard.setClipEntry(
                    ClipEntry(
                        ClipData.newPlainText(
                            localizedResources.getString(R.string.management_clipboard_full_domain),
                            domain
                        )
                    )
                )
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                    Toast.makeText(
                        context,
                        localizedResources.getString(R.string.management_domain_copied),
                        Toast.LENGTH_SHORT
                    ).show()
                }
            } catch (exception: CancellationException) {
                throw exception
            } catch (exception: Exception) {
                Toast.makeText(
                    context,
                    localizedResources.getString(R.string.management_domain_copy_failed),
                    Toast.LENGTH_SHORT
                ).show()
            }
        }
    }
    val handleAllowDomain: (String) -> Unit = { domain ->
        if (domain !in pendingAllowDomains) {
            pendingAllowDomains = pendingAllowDomains + domain
            scope.launch {
                try {
                    val token = try {
                        onAllowBlockedDomain(domain)
                    } catch (exception: CancellationException) {
                        throw exception
                    } catch (exception: Exception) {
                        snackbarHostState.showSnackbar(
                            localizedResources.getString(
                                R.string.management_allow_rule_failed,
                                exception.localizedMessage
                                    ?: localizedResources.getString(R.string.management_try_again_later)
                            )
                        )
                        return@launch
                    }

                    val result = snackbarHostState.showSnackbar(
                        message = localizedResources.getString(R.string.management_exact_domain_allowed, domain),
                        actionLabel = localizedResources.getString(R.string.management_undo),
                        withDismissAction = true
                    )
                    if (result == SnackbarResult.ActionPerformed) {
                        try {
                            val restored = onUndoDomainRule(token)
                            snackbarHostState.showSnackbar(
                                if (restored) {
                                    localizedResources.getString(R.string.management_rule_change_undone)
                                } else {
                                    localizedResources.getString(R.string.management_rule_changed_cannot_undo)
                                }
                            )
                        } catch (exception: CancellationException) {
                            throw exception
                        } catch (exception: Exception) {
                            snackbarHostState.showSnackbar(
                                localizedResources.getString(
                                    R.string.management_undo_rule_failed,
                                    exception.localizedMessage
                                        ?: localizedResources.getString(R.string.management_try_again_later)
                                )
                            )
                        }
                    }
                } finally {
                    pendingAllowDomains = pendingAllowDomains - domain
                }
            }
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .testTag(if (showTechnicalLogs) "logs_console" else "blocked_events"),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item(key = "logs_heading") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = stringResource(R.string.management_logs_heading),
                        style = MaterialTheme.typography.titleLarge,
                        color = ColorTextPrimary
                    )
                    if (showTechnicalLogs) {
                        IconButton(
                            onClick = onClearLogs,
                            modifier = Modifier
                                .size(48.dp)
                                .testTag("clear_logs_button")
                        ) {
                            Icon(
                                imageVector = Icons.Default.DeleteSweep,
                                contentDescription = stringResource(R.string.management_clear_technical_logs),
                                tint = ColorTextSecondary
                            )
                        }
                    }
                }
            }

            item(key = "logs_mode") {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .selectableGroup(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    LogModeChoice(
                        label = stringResource(R.string.management_domain_decisions_tab),
                        selected = !showTechnicalLogs,
                        modifier = Modifier.weight(1f),
                        onClick = { showTechnicalLogs = false }
                    )
                    LogModeChoice(
                        label = stringResource(R.string.management_technical_logs_tab),
                        selected = showTechnicalLogs,
                        modifier = Modifier.weight(1f),
                        onClick = { showTechnicalLogs = true }
                    )
                }
            }

            if (showTechnicalLogs) {
                technicalLogItems(logs)
            } else {
                item(key = "decision_events_description") {
                    Text(
                        text = stringResource(R.string.management_domain_decisions_description),
                        style = MaterialTheme.typography.bodyMedium,
                        color = ColorTextSecondary
                    )
                }
                item(key = "decision_event_tools") {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = domainSearchQuery,
                            onValueChange = { domainSearchQuery = it },
                            modifier = Modifier.fillMaxWidth().testTag("domain_log_search"),
                            label = { Text(stringResource(R.string.management_domain_search_label)) },
                            placeholder = { Text(stringResource(R.string.management_domain_search_hint)) },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                            trailingIcon = {
                                if (domainSearchQuery.isNotEmpty()) {
                                    IconButton(
                                        onClick = { domainSearchQuery = "" },
                                        modifier = Modifier.size(48.dp).testTag("clear_domain_search")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.Close,
                                            contentDescription = stringResource(R.string.management_clear_domain_search),
                                            tint = ColorTextSecondary
                                        )
                                    }
                                }
                            }
                        )
                        FlowRow(
                            modifier = Modifier.fillMaxWidth().selectableGroup(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            FilterChip(
                                selected = selectedDomainFilter == DomainLogFilter.ALL,
                                onClick = { selectedDomainFilter = DomainLogFilter.ALL },
                                label = { Text(stringResource(R.string.management_filter_all)) },
                                modifier = Modifier.testTag("domain_filter_all")
                            )
                            FilterChip(
                                selected = selectedDomainFilter == DomainLogFilter.BLOCKED,
                                onClick = { selectedDomainFilter = DomainLogFilter.BLOCKED },
                                label = { Text(stringResource(R.string.management_filter_blocked)) },
                                modifier = Modifier.testTag("domain_filter_blocked")
                            )
                            FilterChip(
                                selected = selectedDomainFilter == DomainLogFilter.ALLOWED,
                                onClick = { selectedDomainFilter = DomainLogFilter.ALLOWED },
                                label = { Text(stringResource(R.string.management_filter_allowed)) },
                                modifier = Modifier.testTag("domain_filter_allowed")
                            )
                        }
                    }
                }
                if (blockedEvents.isEmpty()) {
                    item(key = "decision_events_empty") {
                        EmptyMessage(
                            icon = Icons.Default.Search,
                            title = stringResource(R.string.management_no_recent_domain_decisions),
                            description = stringResource(R.string.management_no_recent_domain_decisions_description)
                        )
                    }
                } else if (filteredEvents.isEmpty()) {
                    item(key = "decision_events_no_results") {
                        Column(modifier = Modifier.fillMaxWidth().testTag("domain_log_no_results")) {
                            EmptyMessage(
                                icon = Icons.Default.Search,
                                title = stringResource(R.string.management_no_matching_domain_decisions),
                                description = stringResource(R.string.management_domain_decisions_try_again)
                            )
                        }
                    }
                } else {
                    items(filteredEvents, key = { it.id }) { event ->
                        DomainDecisionEventRow(
                            event = event,
                            hasAllowRule = ruleMatcher.decisionFor(event.domain) == DomainRuleAction.ALLOW,
                            isPending = event.domain in pendingAllowDomains,
                            locale = locale,
                            onCopyDomain = handleCopyDomain,
                            onAllowDomain = handleAllowDomain
                        )
                    }
                }
            }
        }

        if (snackbarHostState.currentSnackbarData != null) {
            SnackbarHost(
                hostState = snackbarHostState,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp)
            ) { data ->
                Snackbar(
                    actionOnNewLine = data.visuals.actionLabel != null,
                    action = data.visuals.actionLabel?.let { label ->
                        {
                            TextButton(
                                onClick = { data.performAction() },
                                modifier = Modifier.heightIn(min = 48.dp),
                                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.inversePrimary)
                            ) { Text(label) }
                        }
                    },
                    dismissAction = if (data.visuals.withDismissAction) {
                        {
                            IconButton(onClick = { data.dismiss() }) {
                                Icon(Icons.Default.Close, contentDescription = stringResource(R.string.management_dismiss_notification))
                            }
                        }
                    } else null
                ) {
                    Text(data.visuals.message, maxLines = 3, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}


private fun LazyListScope.technicalLogItems(logs: List<String>) {
    item(key = "technical_logs_description") {
        Text(
            text = stringResource(R.string.management_technical_logs_background_summary),
            style = MaterialTheme.typography.bodyMedium,
            color = ColorTextSecondary
        )
    }
    if (logs.isEmpty()) {
        item(key = "technical_logs_empty") {
            EmptyMessage(
                icon = Icons.Default.Code,
                title = stringResource(R.string.management_no_technical_logs),
                description = stringResource(R.string.management_no_technical_logs_description)
            )
        }
    } else {
        items(logs) { log ->
            Text(
                text = log,
                color = getLogColor(log),
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 2.dp)
            )
        }
    }
}
