package io.github.xiangwang2000.dnsshield.ui

import android.content.ActivityNotFoundException
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.DnsBackupImportCounts
import io.github.xiangwang2000.dnsshield.viewmodel.DnsBackupController

@Composable
internal fun DnsBackupDialog(
    controller: DnsBackupController,
    onClose: () -> Unit
) {
    val state by controller.state.collectAsStateWithLifecycle()
    val createDocument = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) {
        if (it != null) controller.exportTo(it)
    }
    val openDocument = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) {
        if (it != null) controller.previewFrom(it)
    }
    fun close() {
        if (!state.busy) {
            controller.reset()
            onClose()
        }
    }
    fun pickDocument(launch: () -> Unit) {
        try {
            launch()
        } catch (_: ActivityNotFoundException) {
            controller.documentPickerUnavailable()
        } catch (_: SecurityException) {
            controller.documentPickerUnavailable()
        }
    }

    val preview = state.preview
    val imported = state.imported
    AlertDialog(
        onDismissRequest = ::close,
        modifier = Modifier.imePadding().semantics { testTagsAsResourceId = true }.testTag("dns_backup_dialog"),
        title = { Text(stringResource(R.string.backup_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                when {
                    state.busy -> {
                        LinearProgressIndicator(Modifier.fillMaxWidth())
                        Text(stringResource(R.string.backup_working))
                    }
                    preview != null -> {
                        BackupCounts(preview.counts, imported = false)
                        Text(stringResource(R.string.backup_merge_notice))
                    }
                    imported != null -> {
                        BackupCounts(imported, imported = true)
                        if (imported.excludedApps.added > 0) {
                            Text(stringResource(R.string.backup_exclusions_notice))
                        }
                    }
                    else -> {
                        Text(stringResource(R.string.backup_scope))
                        Text(stringResource(R.string.backup_file_privacy), style = MaterialTheme.typography.bodySmall)
                        state.message?.let { Text(stringResource(it), modifier = Modifier.testTag("dns_backup_status")) }
                        OutlinedButton(
                            onClick = { pickDocument { createDocument.launch("dns-shield-backup.json") } },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("dns_backup_export")
                        ) { Text(stringResource(R.string.backup_export)) }
                        OutlinedButton(
                            onClick = { pickDocument { openDocument.launch(arrayOf("application/json", "text/plain")) } },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("dns_backup_import")
                        ) { Text(stringResource(R.string.backup_import)) }
                    }
                }
            }
        },
        confirmButton = {
            if (preview != null) {
                TextButton(onClick = controller::applyPreview, modifier = Modifier.testTag("dns_backup_apply")) {
                    Text(stringResource(R.string.backup_confirm))
                }
            } else if (!state.busy) {
                TextButton(onClick = ::close) { Text(stringResource(R.string.backup_close)) }
            }
        },
        dismissButton = {
            if (preview != null) {
                TextButton(onClick = controller::reset) { Text(stringResource(R.string.backup_cancel)) }
            }
        }
    )
}

@Composable
private fun BackupCounts(counts: DnsBackupImportCounts, imported: Boolean) {
    Text(
        stringResource(
            if (imported) R.string.backup_import_result else R.string.backup_import_preview,
            counts.domainRules.added,
            counts.customResolvers.added,
            counts.excludedApps.added
        ),
        modifier = Modifier.testTag("dns_backup_counts")
    )
    Text(
        stringResource(
            R.string.backup_skipped,
            counts.domainRules.duplicates + counts.customResolvers.duplicates + counts.excludedApps.duplicates,
            counts.domainRules.conflicts + counts.customResolvers.conflicts + counts.excludedApps.conflicts
        )
    )
}
