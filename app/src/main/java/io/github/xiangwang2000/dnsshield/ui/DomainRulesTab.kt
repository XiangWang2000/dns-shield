package io.github.xiangwang2000.dnsshield.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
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
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.blocking.DomainNameNormalizer
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextPrimary
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextSecondary
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleSaveResult
import io.github.xiangwang2000.dnsshield.viewmodel.LocalBlocklistController
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
internal fun DomainRulesTab(
    rules: List<UserDomainRuleEntity>,
    searchQuery: String,
    onSearchChange: (String) -> Unit,
    onSaveRule: suspend (String, DomainRuleAction, Boolean, String?) -> DomainRuleSaveResult,
    onDeleteRule: suspend (UserDomainRuleEntity) -> Boolean,
    localBlocklists: LocalBlocklistController? = null
) {
    var showAddDialog by rememberSaveable { mutableStateOf(false) }
    var domainInput by rememberSaveable { mutableStateOf("") }
    var selectedAction by rememberSaveable { mutableStateOf(DomainRuleAction.ALLOW) }
    var includeSubdomains by rememberSaveable { mutableStateOf(false) }
    var validationError by remember { mutableStateOf<String?>(null) }
    var isSaving by remember { mutableStateOf(false) }
    var showRuleConflict by remember { mutableStateOf(false) }
    var conflictingRule by remember { mutableStateOf<UserDomainRuleEntity?>(null) }
    var pendingDeleteRule by remember { mutableStateOf<UserDomainRuleEntity?>(null) }
    var deleteError by remember { mutableStateOf<String?>(null) }
    var isDeleting by remember { mutableStateOf(false) }
    var showLocalBlocklistManager by rememberSaveable { mutableStateOf(false) }
    val localizedResources = LocalResources.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val filteredRules = remember(rules, searchQuery) {
        if (searchQuery.isBlank()) {
            rules
        } else {
            val searchTerms = listOfNotNull(
                searchQuery.trim().takeIf { it.isNotEmpty() },
                DomainNameNormalizer.normalize(searchQuery)
            ).distinct()
            rules.filter { rule ->
                searchTerms.any { term -> rule.domain.contains(term, ignoreCase = true) }
            }
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .testTag("domain_rules_list"),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item(key = "domain_rules_heading") {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = stringResource(R.string.management_domain_rules_heading),
                            style = MaterialTheme.typography.titleLarge,
                            color = ColorTextPrimary
                        )
                        Button(
                            onClick = {
                                domainInput = ""
                                selectedAction = DomainRuleAction.ALLOW
                                includeSubdomains = false
                                validationError = null
                                showAddDialog = true
                            },
                            modifier = Modifier
                                .defaultMinSize(minHeight = 48.dp)
                                .testTag("add_domain_rule_button")
                        ) {
                            Text(stringResource(R.string.management_add))
                        }
                    }
                    Text(
                        text = stringResource(R.string.management_domain_rules_priority),
                        style = MaterialTheme.typography.bodyMedium,
                        color = ColorTextSecondary
                    )
                    localBlocklists?.let { controller ->
                        TextButton(
                            onClick = { showLocalBlocklistManager = true },
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("local_blocklist_manage_open")
                        ) {
                            Text(stringResource(R.string.local_blocklist_manage))
                        }
                        if (showLocalBlocklistManager) {
                            LocalBlocklistManager(
                                controller = controller,
                                onClose = { showLocalBlocklistManager = false }
                            )
                        }
                    }
                }
            }

            item(key = "domain_rules_search") {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = onSearchChange,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("domain_rules_search"),
                    singleLine = true,
                    label = { Text(stringResource(R.string.management_domain_search_label)) },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                    trailingIcon = if (searchQuery.isNotEmpty()) {
                        {
                            IconButton(
                                onClick = { onSearchChange("") },
                                modifier = Modifier.size(48.dp)
                            ) {
                                Icon(Icons.Default.Close, contentDescription = stringResource(R.string.management_clear_search))
                            }
                        }
                    } else {
                        null
                    }
                )
            }

            if (filteredRules.isEmpty()) {
                item(key = "domain_rules_empty") {
                    EmptyMessage(
                        icon = Icons.Default.Search,
                        title = if (searchQuery.isBlank()) {
                            stringResource(R.string.management_no_domain_rules)
                        } else {
                            stringResource(R.string.management_no_matching_domain_rules)
                        },
                        description = if (searchQuery.isBlank()) {
                            stringResource(R.string.management_domain_rules_empty_description)
                        } else {
                            stringResource(R.string.management_domain_rules_try_another_search)
                        }
                    )
                }
            } else {
                items(filteredRules, key = { it.id }) { rule ->
                    DomainRuleRow(
                        rule = rule,
                        onDelete = {
                            deleteError = null
                            pendingDeleteRule = rule
                        }
                    )
                }
            }
        }

        SnackbarHost(
            hostState = snackbarHostState,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(12.dp)
        )
    }

    DomainRuleEditorDialog(
        visible = showAddDialog,
        domainInput = domainInput,
        onDomainInputChange = {
            domainInput = it
            validationError = null
        },
        selectedAction = selectedAction,
        onSelectedActionChange = {
            selectedAction = it
            validationError = null
        },
        includeSubdomains = includeSubdomains,
        onIncludeSubdomainsChange = {
            includeSubdomains = it
            validationError = null
        },
        validationError = validationError,
        isSaving = isSaving,
        showRuleConflict = showRuleConflict,
        conflictingRule = conflictingRule,
        onDismiss = {
            if (!isSaving) {
                showAddDialog = false
                showRuleConflict = false
                conflictingRule = null
            }
        },
        onBack = {
            if (!isSaving) {
                if (showRuleConflict) {
                    showRuleConflict = false
                    conflictingRule = null
                    validationError = null
                } else {
                    showAddDialog = false
                }
            }
        },
        onSave = {
            if (!isSaving) {
                isSaving = true
                validationError = null
                scope.launch {
                    try {
                        when (
                            val result = onSaveRule(
                                domainInput,
                                selectedAction,
                                includeSubdomains,
                                if (showRuleConflict) conflictingRule?.revision else null
                            )
                        ) {
                            DomainRuleSaveResult.Saved -> {
                                showAddDialog = false
                                showRuleConflict = false
                                conflictingRule = null
                                domainInput = ""
                                includeSubdomains = false
                                selectedAction = DomainRuleAction.ALLOW
                            }
                            is DomainRuleSaveResult.Conflict -> {
                                conflictingRule = result.existingRule
                                showRuleConflict = true
                            }
                            is DomainRuleSaveResult.ValidationError -> {
                                validationError = result.message
                                showRuleConflict = false
                            }
                        }
                    } catch (exception: CancellationException) {
                        throw exception
                    } catch (exception: Exception) {
                        validationError = localizedResources.getString(
                            R.string.management_save_rule_failed,
                            exception.localizedMessage ?: localizedResources.getString(R.string.management_try_again_later)
                        )
                        showRuleConflict = false
                    } finally {
                        isSaving = false
                    }
                }
            }
        }
    )

    pendingDeleteRule?.let { rule ->
        DomainRuleDeleteDialog(
            rule = rule,
            error = deleteError,
            isDeleting = isDeleting,
            onDismiss = {
                if (!isDeleting) {
                    pendingDeleteRule = null
                    deleteError = null
                }
            },
            onConfirm = {
                if (!isDeleting) {
                    scope.launch {
                        isDeleting = true
                        deleteError = null
                        try {
                            if (onDeleteRule(rule)) {
                                pendingDeleteRule = null
                                snackbarHostState.showSnackbar(localizedResources.getString(R.string.management_domain_rule_deleted))
                            } else {
                                deleteError = localizedResources.getString(R.string.domain_rule_delete_conflict)
                            }
                        } catch (exception: CancellationException) {
                            throw exception
                        } catch (exception: Exception) {
                            deleteError = localizedResources.getString(
                                R.string.management_delete_rule_failed,
                                exception.localizedMessage ?: localizedResources.getString(R.string.management_try_again_later)
                            )
                        } finally {
                            isDeleting = false
                        }
                    }
                }
            }
        )
    }
}
