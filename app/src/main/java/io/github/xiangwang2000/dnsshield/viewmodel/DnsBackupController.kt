package io.github.xiangwang2000.dnsshield.viewmodel

import android.content.ContentResolver
import android.net.Uri
import androidx.annotation.StringRes
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.DnsBackupException
import io.github.xiangwang2000.dnsshield.data.DnsBackupFailure
import io.github.xiangwang2000.dnsshield.data.DnsBackupImportCounts
import io.github.xiangwang2000.dnsshield.data.DnsBackupImportPreview
import io.github.xiangwang2000.dnsshield.data.DnsBackupRepository
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal data class DnsBackupUiState(
    val busy: Boolean = false,
    val preview: DnsBackupImportPreview? = null,
    val imported: DnsBackupImportCounts? = null,
    @StringRes val message: Int? = null
)

internal class DnsBackupController(
    private val documents: ContentResolver,
    private val repository: DnsBackupRepository,
    private val scope: CoroutineScope,
    private val onRulesImported: () -> Unit
) {
    private val _state = MutableStateFlow(DnsBackupUiState())
    val state = _state.asStateFlow()

    fun exportTo(uri: Uri) = runOperation(R.string.backup_export_failed) {
        val bytes = repository.export()
        withContext(Dispatchers.IO) {
            val output = documents.openOutputStream(uri, "wt") ?: throw IOException()
            output.use { it.write(bytes) }
        }
        DnsBackupUiState(message = R.string.backup_exported)
    }

    fun previewFrom(uri: Uri) = runOperation(R.string.backup_read_failed) {
        val preview = withContext(Dispatchers.IO) {
            val input = documents.openInputStream(uri) ?: throw IOException()
            input.use { repository.previewImport(it) }
        }
        DnsBackupUiState(preview = preview)
    }

    fun applyPreview() {
        val preview = _state.value.preview ?: return
        runOperation(R.string.backup_import_failed) {
            val result = repository.applyImport(preview)
            if (result.counts.domainRules.added > 0) onRulesImported()
            DnsBackupUiState(imported = result.counts)
        }
    }

    fun reset() {
        if (!_state.value.busy) _state.value = DnsBackupUiState()
    }

    fun documentPickerUnavailable() {
        if (!_state.value.busy) _state.value = DnsBackupUiState(message = R.string.backup_picker_unavailable)
    }

    private fun runOperation(
        @StringRes failureMessage: Int,
        operation: suspend () -> DnsBackupUiState
    ) {
        val previous = _state.value
        if (previous.busy) return
        _state.value = DnsBackupUiState(busy = true)
        scope.launch {
            _state.value = try {
                operation()
            } catch (cancelled: CancellationException) {
                _state.value = previous
                throw cancelled
            } catch (failure: DnsBackupException) {
                DnsBackupUiState(message = when (failure.failure) {
                    DnsBackupFailure.FILE_TOO_LARGE, DnsBackupFailure.TOO_MANY_ITEMS -> R.string.backup_too_large
                    DnsBackupFailure.UNSUPPORTED_FORMAT, DnsBackupFailure.UNSUPPORTED_VERSION -> R.string.backup_unsupported
                    DnsBackupFailure.PUBLIC_SUFFIX_UNAVAILABLE -> R.string.backup_public_suffix_unavailable
                    DnsBackupFailure.INVALID_JSON, DnsBackupFailure.INVALID_CONTENT ->
                        if (failureMessage == R.string.backup_export_failed) failureMessage else R.string.backup_invalid
                })
            } catch (_: Exception) {
                DnsBackupUiState(message = failureMessage)
            }
        }
    }
}
