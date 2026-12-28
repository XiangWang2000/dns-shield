package io.github.xiangwang2000.dnsshield.update

import android.app.Application
import android.content.Context
import android.content.Intent
import android.util.Log
import androidx.annotation.StringRes
import androidx.core.content.edit
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.BuildConfig
import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.getAndUpdate
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class UpdatePhase {
    Idle, Checking, Available, InstallPermission, Downloading, Installing
}

internal data class AppUpdateUiState(
    val autoCheck: Boolean,
    val phase: UpdatePhase = UpdatePhase.Idle,
    val available: AppUpdate? = null,
    @StringRes val messageResId: Int? = null
)

internal class AppUpdateViewModel(
    application: Application,
    providedReleases: GitHubAppUpdates?
) : AndroidViewModel(application) {
    constructor(application: Application) : this(application, null)

    private val releases by lazy { providedReleases ?: GitHubAppUpdates() }
    private val installer = AndroidUpdateInstaller(application)
    private val downloadDirectory = File(application.cacheDir, "app-updates")
    private val prefs = application.getSharedPreferences("app_updates", Context.MODE_PRIVATE)
    private val _state = MutableStateFlow(
        AppUpdateUiState(
            autoCheck = prefs.getBoolean(AUTO_CHECK, false),
            messageResId = if (prefs.getInt(INSTALL_STARTED_FROM_VERSION_CODE, -1) == BuildConfig.VERSION_CODE) {
                R.string.update_interrupted
            } else {
                null
            }
        )
    )
    val state = _state.asStateFlow()

    private val _confirmation = MutableStateFlow<Intent?>(null)
    val confirmation = _confirmation.asStateFlow()

    private var operation: Job? = null
    private val operationRunning: Boolean get() = operation?.isCompleted == false

    fun onForeground() {
        if (!_state.value.autoCheck) return
        val now = System.currentTimeMillis()
        val previous = prefs.getLong(LAST_CHECK, 0L)
        if (now - previous !in 0L until CHECK_INTERVAL_MS) checkForUpdate()
    }

    fun setAutoCheck(enabled: Boolean) {
        prefs.edit { putBoolean(AUTO_CHECK, enabled) }
        _state.update { it.copy(autoCheck = enabled) }
        if (enabled) onForeground()
    }

    fun checkForUpdate() {
        if (operationRunning || _state.value.phase == UpdatePhase.InstallPermission) return
        prefs.edit {
            putLong(LAST_CHECK, System.currentTimeMillis())
            remove(INSTALL_STARTED_FROM_VERSION_CODE)
        }
        _state.update { it.copy(phase = UpdatePhase.Checking, available = null, messageResId = null) }
        operation = viewModelScope.launch {
            try {
                val update = releases.check(BuildConfig.VERSION_NAME)
                if (update != null) {
                    showAvailable(update)
                } else {
                    _state.update { it.copy(phase = UpdatePhase.Idle, messageResId = R.string.update_no_new_version) }
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                Log.w(TAG, "Update check failed: " + error.javaClass.simpleName)
                _state.update { it.copy(phase = UpdatePhase.Idle, messageResId = R.string.update_check_failed) }
            }
        }
    }

    fun requestInstall(): Intent? {
        val current = _state.value
        val update = current.available ?: return null
        if (operationRunning || current.phase != UpdatePhase.Available) return null
        if (!installer.canInstall()) {
            _state.update { it.copy(phase = UpdatePhase.InstallPermission, messageResId = null) }
            return installer.permissionIntent()
        }
        downloadAndInstall(update)
        return null
    }

    fun onInstallPermissionResult() {
        val current = _state.value
        val update = current.available ?: return
        if (current.phase != UpdatePhase.InstallPermission) return
        if (installer.canInstall()) {
            downloadAndInstall(update)
        } else {
            showAvailable(update, R.string.update_permission_required)
        }
    }

    fun onInstallPermissionLaunchFailed() {
        _state.value.available?.let { showAvailable(it, R.string.update_permission_settings_failed) }
    }

    fun takeInstallConfirmation(): Intent? = _confirmation.getAndUpdate { null }

    fun onInstallConfirmationLaunchFailed() {
        _state.value.available?.let { showAvailable(it, R.string.update_installer_open_failed) }
        operation?.cancel()
    }

    fun cancelDownload() {
        if (_state.value.phase == UpdatePhase.Downloading) operation?.cancel()
    }

    private fun downloadAndInstall(update: AppUpdate) {
        _state.update { it.copy(phase = UpdatePhase.Downloading, messageResId = null) }
        operation = viewModelScope.launch {
            var downloaded: File? = null
            var retainDownloaded = false
            try {
                val apk = releases.download(update, downloadDirectory)
                downloaded = apk
                _state.update { it.copy(phase = UpdatePhase.Installing) }
                withContext(Dispatchers.IO) {
                    // The install can replace this process before it receives the result.
                    prefs.edit(commit = true) {
                        putInt(INSTALL_STARTED_FROM_VERSION_CODE, BuildConfig.VERSION_CODE)
                    }
                }
                when (installer.install(apk, update.versionName) { _confirmation.value = it }) {
                    InstallOutcome.Installed -> {
                        _state.update {
                            it.copy(phase = UpdatePhase.Idle, available = null, messageResId = R.string.update_installed)
                        }
                    }
                    InstallOutcome.Cancelled -> {
                        showAvailable(update, R.string.update_install_cancelled)
                    }
                    InstallOutcome.Failed -> {
                        showAvailable(update, R.string.update_install_failed)
                    }
                    InstallOutcome.RetryableFailure -> {
                        retainDownloaded = true
                        showAvailable(update, R.string.update_install_failed)
                    }
                }
            } catch (error: CancellationException) {
                if (_state.value.phase == UpdatePhase.Downloading) showAvailable(update, R.string.update_download_cancelled)
                throw error
            } catch (error: Exception) {
                Log.w(TAG, "Update failed: " + error.javaClass.simpleName)
                val messageResId = if (_state.value.phase == UpdatePhase.Downloading) {
                    R.string.update_download_failed
                } else {
                    R.string.update_verify_failed
                }
                showAvailable(update, messageResId)
            } finally {
                _confirmation.value = null
                downloaded?.let { apk ->
                    withContext(NonCancellable + Dispatchers.IO) {
                        prefs.edit(commit = true) { remove(INSTALL_STARTED_FROM_VERSION_CODE) }
                        if (!retainDownloaded) apk.delete()
                    }
                }
            }
        }
    }

    private fun showAvailable(update: AppUpdate, @StringRes messageResId: Int? = null) {
        _state.update { it.copy(phase = UpdatePhase.Available, available = update, messageResId = messageResId) }
    }

    private companion object {
        const val TAG = "AppUpdate"
        const val AUTO_CHECK = "auto_check"
        const val LAST_CHECK = "last_check"
        const val INSTALL_STARTED_FROM_VERSION_CODE = "install_started_from_version_code"
        const val CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000L
    }
}
