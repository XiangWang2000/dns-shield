package io.github.xiangwang2000.dnsshield.viewmodel

import android.content.ContentResolver
import android.net.Uri
import android.os.CancellationSignal
import android.provider.OpenableColumns
import androidx.annotation.StringRes
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.blocking.LocalBlocklistLimit
import io.github.xiangwang2000.dnsshield.blocking.LocalBlocklistLimitException
import io.github.xiangwang2000.dnsshield.blocking.LocalBlocklistParser
import io.github.xiangwang2000.dnsshield.blocking.LocalBlocklistPreview
import io.github.xiangwang2000.dnsshield.data.LocalBlocklistDao
import java.io.Closeable
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val previewDispatcher = Dispatchers.IO.limitedParallelism(2)

internal data class LocalBlocklistImportPreview(
    val name: String,
    val contents: LocalBlocklistPreview,
    val remainingDomains: Int
) {
    val exceedsCapacity: Boolean
        get() = contents.domains.size > remainingDomains
}

internal data class LocalBlocklistUiState(
    val busy: Boolean = false,
    val canCancel: Boolean = false,
    val preview: LocalBlocklistImportPreview? = null,
    @StringRes val message: Int? = null,
    val isError: Boolean = false
)

internal class LocalBlocklistController(
    private val documents: ContentResolver,
    private val dao: LocalBlocklistDao,
    private val scope: CoroutineScope,
    private val defaultName: () -> String
) {
    private val _state = MutableStateFlow(LocalBlocklistUiState())
    val state = _state.asStateFlow()
    val lists = dao.observeLists().stateIn(scope, SharingStarted.WhileSubscribed(5_000), emptyList())
    private var previewGeneration = 0L
    private var previewJob: Job? = null
    private var previewRead: PreviewRead? = null

    fun previewFrom(uri: Uri) {
        val previous = _state.value
        if (previous.busy) return

        val generation = ++previewGeneration
        val read = PreviewRead()
        previewRead = read
        _state.value = previous.copy(
            busy = true,
            canCancel = true,
            message = null,
            isError = false
        )

        val job = scope.launch(start = CoroutineStart.LAZY) {
            try {
                val parsed = withContext(previewDispatcher) {
                    require(uri.scheme == ContentResolver.SCHEME_CONTENT)
                    val name = documentName(uri, read)
                    read.cancellationSignal.throwIfCanceled()
                    val descriptor = documents.openAssetFileDescriptor(uri, "r", read.cancellationSignal)
                        ?: throw IOException("No document stream")
                    descriptor.use {
                        val input = it.createInputStream()
                        if (!read.track(input)) throw CancellationException("Preview cancelled")
                        try {
                            name to input.use(LocalBlocklistParser::parse)
                        } finally {
                            read.clear(input)
                        }
                    }
                }
                val preview = LocalBlocklistImportPreview(
                    parsed.first,
                    parsed.second,
                    dao.remainingDomainCapacity()
                )
                if (generation == previewGeneration) {
                    _state.value = LocalBlocklistUiState(preview = preview)
                }
            } catch (cancelled: CancellationException) {
                if (generation == previewGeneration) _state.value = previous
                throw cancelled
            } catch (limit: LocalBlocklistLimitException) {
                if (generation == previewGeneration) {
                    val message = when (limit.limit) {
                        LocalBlocklistLimit.BYTES -> R.string.local_blocklist_input_too_large
                        LocalBlocklistLimit.DOMAINS -> R.string.local_blocklist_capacity_reached
                    }
                    _state.value = previous.copy(message = message, isError = true)
                }
            } catch (_: Exception) {
                if (generation == previewGeneration) {
                    _state.value = previous.copy(
                        message = R.string.local_blocklist_read_failed,
                        isError = true
                    )
                }
            } finally {
                if (generation == previewGeneration) {
                    previewRead = null
                    previewJob = null
                }
            }
        }
        previewJob = job
        job.start()
    }

    fun applyPreview() {
        val preview = _state.value.preview?.takeIf {
            it.contents.domains.isNotEmpty() && !it.exceedsCapacity
        } ?: return
        runOperation(R.string.local_blocklist_import_failed) {
            try {
                dao.importList(preview.name, preview.contents.domains)
                LocalBlocklistUiState(message = R.string.local_blocklist_imported)
            } catch (limit: LocalBlocklistLimitException) {
                val remaining = limit.remainingDomains ?: throw limit
                LocalBlocklistUiState(
                    preview = preview.copy(remainingDomains = remaining),
                    message = R.string.local_blocklist_capacity_changed,
                    isError = true
                )
            }
        }
    }

    fun setEnabled(id: Long, enabled: Boolean) = runOperation(R.string.local_blocklist_update_failed) {
        dao.setEnabled(id, enabled)
        LocalBlocklistUiState()
    }

    fun removeList(id: Long) = runOperation(R.string.local_blocklist_remove_failed) {
        val removed = dao.deleteList(id) > 0
        LocalBlocklistUiState(message = R.string.local_blocklist_removed.takeIf { removed })
    }

    fun reset() {
        if (!_state.value.busy) _state.value = LocalBlocklistUiState()
    }

    fun cancelPreview() {
        if (!_state.value.canCancel) return
        ++previewGeneration
        val job = previewJob
        val read = previewRead
        previewJob = null
        previewRead = null
        _state.value = LocalBlocklistUiState()
        job?.cancel()
        read?.cancelOffMain(scope)
    }

    fun documentPickerUnavailable() {
        if (!_state.value.busy) {
            _state.value = LocalBlocklistUiState(
                message = R.string.local_blocklist_picker_unavailable,
                isError = true
            )
        }
    }

    private fun documentName(uri: Uri, read: PreviewRead): String {
        val cursor = try {
            documents.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null,
                read.cancellationSignal
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            if (read.isCancelled()) throw CancellationException("Preview cancelled")
            return defaultName()
        } ?: return defaultName()

        if (!read.track(cursor)) throw CancellationException("Preview cancelled")
        val displayName = try {
            cursor.use { if (it.moveToFirst()) it.getString(0) else null }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            if (read.isCancelled()) throw CancellationException("Preview cancelled")
            null
        } finally {
            read.clear(cursor)
        }
        return displayName?.filterNot(Char::isISOControl)?.trim()?.take(160)
            ?.takeIf(String::isNotBlank) ?: defaultName()
    }

    private fun runOperation(
        @StringRes failureMessage: Int,
        operation: suspend () -> LocalBlocklistUiState
    ) {
        val previous = _state.value
        if (previous.busy) return
        _state.value = previous.copy(busy = true, message = null, isError = false)
        scope.launch {
            _state.value = try {
                operation()
            } catch (cancelled: CancellationException) {
                _state.value = previous
                throw cancelled
            } catch (limit: LocalBlocklistLimitException) {
                val message = when (limit.limit) {
                    LocalBlocklistLimit.BYTES -> R.string.local_blocklist_input_too_large
                    LocalBlocklistLimit.DOMAINS -> R.string.local_blocklist_capacity_reached
                }
                previous.copy(message = message, isError = true)
            } catch (_: Exception) {
                previous.copy(message = failureMessage, isError = true)
            }
        }
    }

    private class PreviewRead {
        val cancellationSignal = CancellationSignal()

        @Volatile
        private var cancelled = false
        private var resource: Closeable? = null

        fun isCancelled(): Boolean = cancelled

        fun track(resource: Closeable): Boolean {
            val closeNow = synchronized(this) {
                if (cancelled) {
                    true
                } else {
                    this.resource = resource
                    false
                }
            }
            if (closeNow) closeResource(resource)
            return !closeNow
        }

        fun clear(resource: Closeable) {
            synchronized(this) {
                if (this.resource === resource) this.resource = null
            }
        }

        fun cancelOffMain(scope: CoroutineScope) {
            val resourceToClose = synchronized(this) {
                cancelled = true
                resource.also {
                    resource = null
                }
            }
            scope.launch(Dispatchers.IO) {
                try {
                    cancellationSignal.cancel()
                } catch (_: RuntimeException) {
                    // A provider can fail to cancel. Still close the local resource.
                }
                closeResource(resourceToClose)
            }
        }

        private fun closeResource(resource: Closeable?) {
            try {
                resource?.close()
            } catch (_: IOException) {
                // The reader may already have closed the descriptor.
            } catch (_: RuntimeException) {
                // A document provider can also fail while closing a cursor.
            }
        }
    }
}