package io.github.xiangwang2000.dnsshield.service

import io.github.xiangwang2000.dnsshield.data.BypassedApp

/** Keep package names and exception messages out of system diagnostics. */
internal fun applyVpnAppExclusions(
    apps: List<BypassedApp>,
    disallow: (String) -> Unit,
    onApplied: (BypassedApp) -> Unit,
    logSummary: (String) -> Unit
): Set<String> {
    val applied = mutableSetOf<String>()
    var failures = 0
    for (app in apps) {
        try {
            disallow(app.packageName)
        } catch (_: Exception) {
            failures++
            continue
        }
        applied.add(app.packageName)
        onApplied(app)
    }
    if (apps.isNotEmpty()) logSummary("VPN app exclusion failures: $failures")
    return applied
}
