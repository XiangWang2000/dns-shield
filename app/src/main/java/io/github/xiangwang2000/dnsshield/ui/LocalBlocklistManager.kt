package io.github.xiangwang2000.dnsshield.ui

import android.content.ActivityNotFoundException
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.LocalBlocklistEntity
import io.github.xiangwang2000.dnsshield.viewmodel.LocalBlocklistController

@Composable
internal fun LocalBlocklistManager(
    controller: LocalBlocklistController,
    onClose: () -> Unit
) {
    val lists by controller.lists.collectAsStateWithLifecycle()
    val state by controller.state.collectAsStateWithLifecycle()
    var pendingRemoval by remember { mutableStateOf<LocalBlocklistEntity?>(null) }
    val openFile = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        uri?.let(controller::previewFrom)
    }

    fun dismiss() {
        if (state.canCancel) {
            controller.cancelPreview()
            return
        }
        if (state.busy) return
        if (pendingRemoval != null) {
            pendingRemoval = null
        } else if (state.preview != null) {
            controller.reset()
        } else {
            controller.reset()
            onClose()
        }
    }

    fun chooseFile() {
        try {
            openFile.launch("*/*")
        } catch (_: ActivityNotFoundException) {
            controller.documentPickerUnavailable()
        } catch (_: SecurityException) {
            controller.documentPickerUnavailable()
        }
    }

    val removal = pendingRemoval
    val preview = state.preview
    AlertDialog(
        onDismissRequest = ::dismiss,
        modifier = Modifier.semantics { testTagsAsResourceId = true }.testTag("local_blocklist_manager_dialog"),
        title = {
            Text(
                stringResource(
                    when {
                        removal != null -> R.string.local_blocklist_remove_title
                        preview != null -> R.string.local_blocklist_preview_title
                        else -> R.string.local_blocklist_title
                    }
                )
            )
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                if (state.busy) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    Text(stringResource(if (state.canCancel) R.string.local_blocklist_reading else R.string.local_blocklist_working))
                }
                when {
                    removal != null -> Text(
                        stringResource(R.string.local_blocklist_remove_prompt, removal.name)
                    )
                    preview != null -> {
                        Text(
                            preview.name,
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.testTag("local_blocklist_preview_name")
                        )
                        Text(
                            stringResource(
                                R.string.local_blocklist_preview_counts,
                                preview.contents.domains.size,
                                preview.contents.duplicates,
                                preview.contents.skipped
                            ),
                            modifier = Modifier.testTag("local_blocklist_preview_counts")
                        )
                        if (preview.contents.skipped > 0) {
                            Text(
                                stringResource(R.string.local_blocklist_skipped_hint),
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Text(
                            stringResource(R.string.local_blocklist_preview_notice),
                            style = MaterialTheme.typography.bodySmall
                        )
                        Text(
                            pluralStringResource(
                                if (preview.exceedsCapacity) R.plurals.local_blocklist_capacity_exceeded
                                else R.plurals.local_blocklist_capacity_remaining,
                                preview.remainingDomains,
                                preview.remainingDomains
                            ),
                            color = if (preview.exceedsCapacity) MaterialTheme.colorScheme.error
                            else MaterialTheme.colorScheme.onSurfaceVariant,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.testTag("local_blocklist_capacity")
                        )
                        if (preview.contents.domains.isEmpty()) {
                            Text(
                                stringResource(R.string.local_blocklist_no_valid_domains),
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                    }
                    else -> {
                        Text(stringResource(R.string.local_blocklist_description))
                        Text(
                            stringResource(R.string.local_blocklist_manual_allow_priority),
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (lists.isEmpty()) {
                            Text(stringResource(R.string.local_blocklist_empty))
                        } else {
                            lists.forEach { list ->
                                LocalBlocklistRow(
                                    list = list,
                                    enabled = !state.busy,
                                    onEnabledChange = { controller.setEnabled(list.id, it) },
                                    onRemove = { pendingRemoval = list }
                                )
                            }
                        }
                        OutlinedButton(
                            onClick = ::chooseFile,
                            enabled = !state.busy,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                                .testTag("local_blocklist_import")
                        ) {
                            Text(stringResource(R.string.local_blocklist_import))
                        }
                    }
                }
                state.message?.let { message ->
                    Text(
                        stringResource(message),
                        color = if (state.isError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
                            .testTag("local_blocklist_status")
                    )
                }
            }
        },
        confirmButton = {
            when {
                removal != null -> TextButton(
                    onClick = {
                        controller.removeList(removal.id)
                        pendingRemoval = null
                    },
                    enabled = !state.busy,
                    modifier = Modifier.testTag("local_blocklist_remove_confirm")
                ) {
                    Text(stringResource(R.string.local_blocklist_remove))
                }
                preview != null -> TextButton(
                    onClick = controller::applyPreview,
                    enabled = !state.busy && preview.contents.domains.isNotEmpty() && !preview.exceedsCapacity,
                    modifier = Modifier.testTag("local_blocklist_apply")
                ) {
                    Text(stringResource(R.string.local_blocklist_apply))
                }
                else -> TextButton(onClick = ::dismiss, enabled = !state.busy) {
                    Text(stringResource(R.string.local_blocklist_close))
                }
            }
        },
        dismissButton = {
            when {
                removal != null -> TextButton(
                    onClick = { pendingRemoval = null },
                    enabled = !state.busy,
                    modifier = Modifier.testTag("local_blocklist_remove_cancel")
                ) {
                    Text(stringResource(R.string.local_blocklist_cancel))
                }
                preview != null -> TextButton(
                    onClick = controller::reset,
                    enabled = !state.busy,
                    modifier = Modifier.testTag("local_blocklist_cancel")
                ) {
                    Text(stringResource(R.string.local_blocklist_cancel))
                }
                state.canCancel -> TextButton(
                    onClick = controller::cancelPreview,
                    modifier = Modifier.testTag("local_blocklist_cancel")
                ) {
                    Text(stringResource(R.string.local_blocklist_cancel))
                }
                else -> Unit
            }
        }
    )
}

@Composable
private fun LocalBlocklistRow(
    list: LocalBlocklistEntity,
    enabled: Boolean,
    onEnabledChange: (Boolean) -> Unit,
    onRemove: () -> Unit
) {
    val toggleLabel = stringResource(R.string.local_blocklist_toggle_accessibility, list.name)
    val removeLabel = stringResource(R.string.local_blocklist_remove_accessibility, list.name)
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Column(
            modifier = Modifier.weight(1f).padding(vertical = 4.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(list.name, style = MaterialTheme.typography.bodyMedium)
            Text(
                pluralStringResource(R.plurals.local_blocklist_domain_count, list.domainCount, list.domainCount),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(
            checked = list.enabled,
            enabled = enabled,
            onCheckedChange = onEnabledChange,
            modifier = Modifier.semantics { contentDescription = toggleLabel }
                .testTag("local_blocklist_toggle_${list.id}")
        )
        IconButton(
            enabled = enabled,
            onClick = onRemove,
            modifier = Modifier.testTag("local_blocklist_remove_${list.id}")
        ) {
            Icon(Icons.Default.DeleteOutline, contentDescription = removeLabel)
        }
    }
}
