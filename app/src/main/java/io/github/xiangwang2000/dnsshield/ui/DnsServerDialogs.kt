package io.github.xiangwang2000.dnsshield.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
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
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.service.DohEndpointConfiguration
import io.github.xiangwang2000.dnsshield.service.isIpLiteral
import io.github.xiangwang2000.dnsshield.viewmodel.CustomDnsServerInput
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
internal fun AddDnsDialog(
    onDismiss: () -> Unit,
    onConfirm: suspend (CustomDnsServerInput) -> String?
) {
    val localizedResources = LocalResources.current
    var name by rememberSaveable { mutableStateOf("") }
    var primaryIp by rememberSaveable { mutableStateOf("") }
    var secondaryIp by rememberSaveable { mutableStateOf("") }
    var allowPlaintextFallback by rememberSaveable { mutableStateOf(false) }
    var primaryDohUrl by rememberSaveable { mutableStateOf("") }
    var primaryBootstrapIps by rememberSaveable { mutableStateOf("") }
    var secondaryDohUrl by rememberSaveable { mutableStateOf("") }
    var secondaryBootstrapIps by rememberSaveable { mutableStateOf("") }
    var attempted by rememberSaveable { mutableStateOf(false) }
    var saveError by remember { mutableStateOf<String?>(null) }
    var isSaving by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val formScrollState = rememberScrollState()
    val nameError = if (attempted && name.isBlank()) stringResource(R.string.dashboard_dns_name_required) else null
    val primaryError = if (attempted && !isIpLiteral(primaryIp.trim())) stringResource(R.string.dashboard_ip_invalid) else null
    val secondaryError = if (attempted && secondaryIp.isNotBlank() && !isIpLiteral(secondaryIp.trim())) {
        stringResource(R.string.dashboard_ip_invalid)
    } else null
    val primaryDohError = if (attempted) DohEndpointConfiguration.validationError(primaryDohUrl, primaryBootstrapIps, !allowPlaintextFallback) else null
    val secondaryDohError = if (attempted) DohEndpointConfiguration.validationError(secondaryDohUrl, secondaryBootstrapIps, !allowPlaintextFallback) else null
    AlertDialog(
        modifier = Modifier.imePadding().semantics { testTagsAsResourceId = true },
        properties = DialogProperties(decorFitsSystemWindows = false),
        onDismissRequest = { if (!isSaving) onDismiss() },
        title = { Text(stringResource(R.string.dashboard_add_resolver_title)) },
        text = {
            Column(Modifier.fillMaxWidth().heightIn(max = 480.dp).testTag("dialog_dns_form").verticalScroll(formScrollState), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                saveError?.let {
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.testTag("dialog_dns_save_error"))
                }
                DnsFormField(
                    name,
                    { name = it; saveError = null },
                    stringResource(R.string.dashboard_resolver_name_label),
                    stringResource(R.string.dashboard_resolver_name_placeholder),
                    nameError,
                    isSaving,
                    "dialog_dns_name_input"
                )
                Row(
                    Modifier.fillMaxWidth().testTag("dialog_plaintext_fallback_switch")
                        .toggleable(value = allowPlaintextFallback, enabled = !isSaving, role = Role.Switch) { allowPlaintextFallback = it; saveError = null },
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(stringResource(R.string.dashboard_plaintext_fallback_title), style = MaterialTheme.typography.titleSmall)
                        Text(if (allowPlaintextFallback) stringResource(R.string.dashboard_plaintext_fallback_enabled)
                            else stringResource(R.string.dashboard_plaintext_fallback_disabled),
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = allowPlaintextFallback, onCheckedChange = null, enabled = !isSaving)
                }
                Text(stringResource(R.string.dashboard_dns_addresses_help),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                DnsFormField(
                    primaryIp, { primaryIp = it; saveError = null },
                    stringResource(R.string.dashboard_dns_primary_label),
                    stringResource(R.string.dashboard_dns_primary_placeholder),
                    primaryError, isSaving, "dialog_dns_primary_input", KeyboardType.Ascii
                )
                DnsFormField(
                    secondaryIp, { secondaryIp = it; saveError = null },
                    stringResource(R.string.dashboard_dns_backup_optional_label),
                    stringResource(R.string.dashboard_dns_backup_placeholder),
                    secondaryError, isSaving, "dialog_dns_secondary_input", KeyboardType.Ascii
                )
                Text(stringResource(R.string.dashboard_doh_optional_title), style = MaterialTheme.typography.titleSmall)
                Text(stringResource(R.string.dashboard_doh_provider_help),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                DnsFormField(
                    primaryDohUrl, { primaryDohUrl = it; saveError = null },
                    stringResource(R.string.dashboard_primary_doh_label),
                    stringResource(R.string.dashboard_primary_doh_placeholder),
                    primaryDohError?.takeUnless { it.isBootstrapError() }?.let { stringResource(it) }, isSaving, "dialog_dns_doh_input", KeyboardType.Uri
                )
                DnsFormField(
                    primaryBootstrapIps, { primaryBootstrapIps = it; saveError = null },
                    stringResource(R.string.dashboard_primary_bootstrap_label),
                    stringResource(R.string.dashboard_primary_bootstrap_placeholder),
                    primaryDohError?.takeIf { it.isBootstrapError() }?.let { stringResource(it) },
                    isSaving, "dialog_dns_bootstrap_input"
                )
                Text(stringResource(R.string.dashboard_bootstrap_help),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                DnsFormField(
                    secondaryDohUrl, { secondaryDohUrl = it; saveError = null },
                    stringResource(R.string.dashboard_backup_doh_label),
                    stringResource(R.string.dashboard_backup_doh_placeholder),
                    secondaryDohError?.takeUnless { it.isBootstrapError() }?.let { stringResource(it) }, isSaving, "dialog_dns_secondary_doh_input", KeyboardType.Uri
                )
                DnsFormField(
                    secondaryBootstrapIps, { secondaryBootstrapIps = it; saveError = null },
                    stringResource(R.string.dashboard_backup_bootstrap_label),
                    stringResource(R.string.dashboard_backup_bootstrap_placeholder),
                    secondaryDohError?.takeIf { it.isBootstrapError() }?.let { stringResource(it) },
                    isSaving, "dialog_dns_secondary_bootstrap_input"
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = !isSaving, modifier = Modifier.heightIn(min = 48.dp).testTag("dialog_confirm_button"),
                onClick = {
                    if (isSaving) return@TextButton
                    attempted = true
                    if (name.isBlank() || !isIpLiteral(primaryIp.trim()) ||
                        (secondaryIp.isNotBlank() && !isIpLiteral(secondaryIp.trim())) ||
                        DohEndpointConfiguration.validationError(primaryDohUrl, primaryBootstrapIps, !allowPlaintextFallback) != null ||
                        DohEndpointConfiguration.validationError(secondaryDohUrl, secondaryBootstrapIps, !allowPlaintextFallback) != null
                    ) {
                        saveError = localizedResources.getString(R.string.dashboard_form_check_fields)
                        scope.launch { formScrollState.scrollTo(0) }
                        return@TextButton
                    }
                    if (!allowPlaintextFallback && !DohEndpointConfiguration.hasUsableEncryptedEndpoint(
                        primaryIp.trim(), secondaryIp.trim().takeIf(String::isNotEmpty),
                        primaryDohUrl.trim().takeIf(String::isNotEmpty), primaryBootstrapIps.trim(),
                        secondaryDohUrl.trim().takeIf(String::isNotEmpty), secondaryBootstrapIps.trim()
                    )) {
                        saveError = localizedResources.getString(R.string.dashboard_form_configure_doh)
                        scope.launch { formScrollState.scrollTo(0) }
                        return@TextButton
                    }
                    isSaving = true
                    saveError = null
                    scope.launch {
                        try {
                            saveError = onConfirm(
                                CustomDnsServerInput(
                                    name = name.trim(),
                                    primaryIp = primaryIp.trim(),
                                    secondaryIp = secondaryIp.trim().takeIf(String::isNotEmpty),
                                    allowPlaintextFallback = allowPlaintextFallback,
                                    primaryDohUrl = primaryDohUrl.trim().takeIf(String::isNotEmpty),
                                    primaryDohBootstrapIps = primaryBootstrapIps.trim().takeIf(String::isNotEmpty),
                                    secondaryDohUrl = secondaryDohUrl.trim().takeIf(String::isNotEmpty),
                                    secondaryDohBootstrapIps = secondaryBootstrapIps.trim().takeIf(String::isNotEmpty)
                                )
                            )
                            if (saveError == null) onDismiss() else formScrollState.scrollTo(0)
                        } catch (cancelled: CancellationException) { throw cancelled }
                        catch (exception: Exception) {
                            saveError = localizedResources.getString(R.string.dashboard_form_save_failed)
                            formScrollState.scrollTo(0)
                        }
                        finally { isSaving = false }
                    }
                }
            ) {
                Text(if (isSaving) stringResource(R.string.dashboard_saving) else stringResource(R.string.dashboard_add))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !isSaving, modifier = Modifier.heightIn(min = 48.dp).testTag("dialog_cancel_button")) {
                Text(stringResource(R.string.dashboard_cancel))
            }
        }
    )
}

private fun Int.isBootstrapError(): Boolean =
    this == R.string.resolver_bootstrap_ip_invalid || this == R.string.resolver_doh_hostname_requires_bootstrap

@Composable
private fun DnsFormField(
    value: String, onValueChange: (String) -> Unit, label: String, placeholder: String,
    error: String?, isSaving: Boolean, tag: String, keyboardType: KeyboardType = KeyboardType.Text
) {
    OutlinedTextField(
        value = value, onValueChange = onValueChange, label = { Text(label) }, placeholder = { Text(placeholder) },
        enabled = !isSaving, isError = error != null, supportingText = error?.let { { Text(it) } },
        singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        modifier = Modifier.fillMaxWidth().testTag(tag)
    )
}
