package io.github.xiangwang2000.dnsshield.viewmodel

import io.github.xiangwang2000.dnsshield.data.BypassedApp

internal fun applyBypassState(apps: List<AppInfo>, saved: List<BypassedApp>?): List<AppInfo> {
    val remaining = saved.orEmpty().associateByTo(linkedMapOf(), BypassedApp::packageName)
    return buildList {
        for (app in apps) {
            val bypassed = remaining.remove(app.packageName)?.isBypassed == true
            add(if (app.isBypassed == bypassed) app else app.copy(isBypassed = bypassed))
        }
        for (app in remaining.values) {
            if (app.isBypassed) {
                add(AppInfo(app.packageName, app.appName.ifBlank { app.packageName }, true, hasLauncherEntry = false))
            }
        }
    }
}

internal fun filterApps(apps: List<AppInfo>, query: String): List<AppInfo> =
    if (query.isBlank()) {
        apps
    } else {
        apps.filter {
            it.appName.contains(query, ignoreCase = true) ||
                it.packageName.contains(query, ignoreCase = true)
        }
    }

internal fun hasVisibleBypassChange(
    saved: Set<String>,
    applied: Set<String>,
    isInstalled: (String) -> Boolean
): Boolean = ((saved - applied) + (applied - saved)).any(isInstalled)
