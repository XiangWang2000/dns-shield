package io.github.xiangwang2000.dnsshield.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextPrimary
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextSecondary
import io.github.xiangwang2000.dnsshield.ui.theme.CyberEmerald

@Composable
internal fun DomainRuleEditorDialog(
    visible: Boolean,
    domainInput: String,
    onDomainInputChange: (String) -> Unit,
    selectedAction: DomainRuleAction,
    onSelectedActionChange: (DomainRuleAction) -> Unit,
    includeSubdomains: Boolean,
    onIncludeSubdomainsChange: (Boolean) -> Unit,
    validationError: String?,
    isSaving: Boolean,
    showRuleConflict: Boolean,
    conflictingRule: UserDomainRuleEntity?,
    onDismiss: () -> Unit,
    onBack: () -> Unit,
    onSave: () -> Unit
) {
    val dialogScrollState = rememberScrollState()
    LaunchedEffect(validationError) {
        if (validationError != null) dialogScrollState.scrollTo(0)
    }
    if (!visible) return

    AlertDialog(
        modifier = Modifier.imePadding().semantics { testTagsAsResourceId = true },
        properties = DialogProperties(decorFitsSystemWindows = false),
        onDismissRequest = onDismiss,
        title = {
            Text(
                if (showRuleConflict) stringResource(R.string.management_confirm_rule_change)
                else stringResource(R.string.management_add_domain_rule)
            )
        },
        text = {
            if (showRuleConflict) {
                val existingAction = conflictingRule?.action?.let {
                    when (it) {
                        DomainRuleAction.BLOCK.name -> stringResource(R.string.management_domain_action_block)
                        DomainRuleAction.ALLOW.name -> stringResource(R.string.management_domain_action_allow)
                        else -> it
                    }
                }
                val existingScope = if (conflictingRule?.includeSubdomains == true) {
                    stringResource(R.string.management_include_subdomains)
                } else {
                    stringResource(R.string.management_domain_only)
                }
                val requestedAction = if (selectedAction == DomainRuleAction.BLOCK) {
                    stringResource(R.string.management_domain_action_block)
                } else {
                    stringResource(R.string.management_domain_action_allow)
                }
                val requestedScope = if (includeSubdomains) {
                    stringResource(R.string.management_include_subdomains)
                } else {
                    stringResource(R.string.management_domain_only)
                }
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (conflictingRule == null) {
                        Text(stringResource(R.string.management_original_rule_missing))
                    } else {
                        Text(
                            stringResource(
                                R.string.management_existing_rule_conflict,
                                conflictingRule.domain,
                                existingAction.orEmpty(),
                                existingScope
                            )
                        )
                    }
                    Text(
                        stringResource(
                            R.string.management_requested_rule_confirmation,
                            domainInput,
                            requestedAction,
                            requestedScope
                        )
                    )
                }
            } else {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 480.dp)
                        .verticalScroll(dialogScrollState)
                        .testTag("domain_rule_dialog_scroll"),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    OutlinedTextField(
                        value = domainInput,
                        onValueChange = onDomainInputChange,
                        enabled = !isSaving,
                        modifier = Modifier.fillMaxWidth().testTag("domain_rule_input"),
                        label = { Text(stringResource(R.string.management_domain_name)) },
                        placeholder = { Text("example.com") },
                        singleLine = true,
                        isError = validationError != null,
                        supportingText = {
                            validationError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                        },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri)
                    )

                    Text(
                        text = stringResource(R.string.management_domain_action_label),
                        style = MaterialTheme.typography.titleSmall,
                        color = ColorTextPrimary
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth().selectableGroup(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        RuleActionChoice(
                            label = stringResource(R.string.management_domain_action_allow),
                            selected = selectedAction == DomainRuleAction.ALLOW,
                            selectedColor = CyberEmerald,
                            enabled = !isSaving,
                            modifier = Modifier.weight(1f),
                            onClick = { onSelectedActionChange(DomainRuleAction.ALLOW) }
                        )
                        RuleActionChoice(
                            label = stringResource(R.string.management_domain_action_block),
                            selected = selectedAction == DomainRuleAction.BLOCK,
                            selectedColor = MaterialTheme.colorScheme.error,
                            enabled = !isSaving,
                            modifier = Modifier.weight(1f),
                            onClick = { onSelectedActionChange(DomainRuleAction.BLOCK) }
                        )
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = 56.dp)
                            .toggleable(
                                value = includeSubdomains,
                                enabled = !isSaving,
                                role = Role.Switch,
                                onValueChange = onIncludeSubdomainsChange
                            )
                            .testTag("domain_rule_include_subdomains"),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.management_include_subdomains),
                                style = MaterialTheme.typography.bodyLarge,
                                color = ColorTextPrimary
                            )
                            Text(
                                text = stringResource(R.string.management_subdomains_help),
                                style = MaterialTheme.typography.bodyMedium,
                                color = ColorTextSecondary
                            )
                        }
                        Switch(
                            checked = includeSubdomains,
                            onCheckedChange = null,
                            enabled = !isSaving
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = onSave,
                enabled = !isSaving,
                modifier = Modifier.testTag(
                    if (showRuleConflict) "confirm_replace_domain_rule_button"
                    else "save_domain_rule_button"
                )
            ) {
                if (isSaving) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        if (showRuleConflict) stringResource(R.string.management_applying_rule)
                        else stringResource(R.string.management_saving_rule)
                    )
                } else {
                    Text(
                        when {
                            !showRuleConflict -> stringResource(R.string.management_save)
                            conflictingRule == null -> stringResource(R.string.management_add_rule)
                            else -> stringResource(R.string.management_replace_rule)
                        }
                    )
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onBack, enabled = !isSaving) {
                Text(
                    if (showRuleConflict) stringResource(R.string.management_back_to_edit)
                    else stringResource(R.string.management_cancel)
                )
            }
        }
    )
}

@Composable
private fun RuleActionChoice(
    label: String,
    selected: Boolean,
    selectedColor: Color,
    enabled: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Row(
        modifier = modifier
            .defaultMinSize(minHeight = 48.dp)
            .selectable(
                selected = selected,
                enabled = enabled,
                role = Role.RadioButton,
                onClick = onClick
            )
            .padding(horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RadioButton(
            selected = selected,
            onClick = null,
            enabled = enabled,
            colors = RadioButtonDefaults.colors(selectedColor = selectedColor)
        )
        Text(
            text = label,
            style = MaterialTheme.typography.bodyLarge,
            color = if (selected) selectedColor else ColorTextPrimary
        )
    }
}
