package io.github.xiangwang2000.dnsshield.viewmodel

import android.app.Application
import android.content.Intent
import android.content.pm.PackageManager
import android.os.SystemClock
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.BypassedApp
import io.github.xiangwang2000.dnsshield.data.DnsDao
import io.github.xiangwang2000.dnsshield.service.DnsVpnService
import io.github.xiangwang2000.dnsshield.service.VpnLifecycleState
import io.github.xiangwang2000.dnsshield.logError
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val APP_LIST_FRESH_MILLIS = 30_000L

private enum class AppLoadStatus { IDLE, LOADING, FAILED }

internal class InstalledAppsController(
    private val application: Application,
    private val dnsDao: DnsDao,
    private val scope: CoroutineScope,
    lifecycleState: StateFlow<VpnLifecycleState>,
    private val addLog: (String) -> Unit
) {
    private val _vpnLifecycleState = lifecycleState
    private val _bypassedApps = MutableStateFlow<List<BypassedApp>?>(null)
    private val _searchQuery = MutableStateFlow("")
    val searchQuery = _searchQuery.asStateFlow()

    private val _appLoadStatus = MutableStateFlow(AppLoadStatus.IDLE)

    private val _installedApps = MutableStateFlow<List<AppInfo>>(emptyList())
    private val _appInventoryRevision = MutableStateFlow(0)
    private val pendingBypassedAppSnapshot = combine(
        _vpnLifecycleState,
        _bypassedApps,
        DnsVpnService.appliedBypassedAppPackageNamesFlow,
        _appInventoryRevision
    ) { lifecycleState, savedBypassedApps, appliedBypassedApps, _ ->
        val shouldShowApplyPrompt = lifecycleState == VpnLifecycleState.RUNNING ||
            lifecycleState == VpnLifecycleState.FAILED
        if (shouldShowApplyPrompt && savedBypassedApps != null) {
            savedBypassedApps.filter(BypassedApp::isBypassed).mapTo(mutableSetOf()) { it.packageName } to appliedBypassedApps
        } else {
            null
        }
    }
    val vpnSettingsModified = pendingBypassedAppSnapshot.map { snapshot ->
        if (snapshot == null) {
            false
        } else {
            withContext(Dispatchers.IO) {
                val packageManager = application.packageManager
                val (saved, applied) = snapshot
                hasVisibleBypassChange(saved, applied) { isPackageInstalled(it, packageManager) }
            }
        }
    }.stateIn(scope, SharingStarted.WhileSubscribed(5_000), false)

    private val installedAppsWithExclusions = combine(_installedApps, _bypassedApps, ::applyBypassState)

    val filteredApps = combine(installedAppsWithExclusions, _searchQuery, ::filterApps).stateIn(
        scope = scope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    internal var installedAppsLoader: suspend () -> List<AppInfo> = {
        withContext(Dispatchers.IO) {
            getInstalledLauncherApps().sortedBy { it.appName.lowercase() }
        }
    }

    private val appListStateFlow: Flow<AppListState> = combine(
        _searchQuery,
        filteredApps,
        _appLoadStatus
    ) { query, apps, status ->
        val error = if (status == AppLoadStatus.FAILED) {
            application.getString(R.string.excluded_apps_load_error)
        } else {
            null
        }
        AppListState(query, apps, status == AppLoadStatus.LOADING, error)
    }

    val state: Flow<AppListState> get() = appListStateFlow

    init {
        scope.launch {
            dnsDao.getBypassedAppsFlow().collect { _bypassedApps.value = it }
        }
    }
    fun setSearchQuery(query: String) {
        _searchQuery.value = query
    }

    // Only tab changes use the cached list. An explicit refresh skips the age check.
    @Volatile private var loadedAtMillis: Long? = null

    fun refreshInstalledAppsIfNeeded() {
        val previous = loadedAtMillis
        if (previous != null && _appLoadStatus.value == AppLoadStatus.IDLE &&
            SystemClock.elapsedRealtime() - previous < APP_LIST_FRESH_MILLIS
        ) return
        refreshInstalledApps()
    }

    fun refreshInstalledApps() {
        val current = _appLoadStatus.value
        if (current == AppLoadStatus.LOADING || !_appLoadStatus.compareAndSet(current, AppLoadStatus.LOADING)) return

        scope.launch {
            var result = AppLoadStatus.IDLE
            try {
                _installedApps.value = installedAppsLoader()
                loadedAtMillis = SystemClock.elapsedRealtime()
                _appInventoryRevision.value += 1
            } catch (exception: CancellationException) {
                throw exception
            } catch (exception: Exception) {
                logError("DnsVpnViewModel", "Failed to load installed apps", exception)
                result = AppLoadStatus.FAILED
            } finally {
                _appLoadStatus.value = result
            }
        }
    }

    private fun isPackageInstalled(packageName: String, packageManager: PackageManager): Boolean =
        try {
            packageManager.getApplicationInfo(packageName, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }

    private fun getInstalledLauncherApps(): List<AppInfo> {
        val pm = application.packageManager
        val mainIntent = Intent(Intent.ACTION_MAIN, null).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val resolveInfos = pm.queryIntentActivities(mainIntent, 0)
        val ownPackageName = application.packageName

        val list = mutableListOf<AppInfo>()
        val processedPackages = mutableSetOf<String>()

        for (resolveInfo in resolveInfos) {
            val packageName = resolveInfo.activityInfo.packageName
            if (packageName == ownPackageName || processedPackages.contains(packageName)) {
                continue
            }
            processedPackages.add(packageName)

            try {
                val appLabel = resolveInfo.loadLabel(pm).toString()
                list.add(AppInfo(packageName, appLabel, isBypassed = false))
            } catch (e: Exception) {
                // A package can disappear during enumeration. Keep the other apps.
            }
        }
        return list
    }

    fun toggleAppBypass(packageName: String, appName: String, shouldBypass: Boolean) {
        scope.launch(Dispatchers.IO) {
            try {
                if (shouldBypass) {
                    dnsDao.insertBypassedApp(BypassedApp(packageName, appName, isBypassed = true))
                    addLog(application.getString(R.string.excluded_app_added_log, appName, packageName))
                } else {
                    dnsDao.deleteBypassedAppByPackage(packageName)
                    addLog(application.getString(R.string.excluded_app_removed_log, appName))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                logError("DnsVpnViewModel", "Failed to update bypassed app", e)
                addLog(application.getString(R.string.excluded_app_update_failed_log, appName))
                return@launch
            }

            if (_vpnLifecycleState.value == VpnLifecycleState.RUNNING &&
                isPackageInstalled(packageName, application.packageManager)
            ) {
                addLog(application.getString(R.string.excluded_apps_restart_log))
            }
        }
    }

}
