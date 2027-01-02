package io.github.xiangwang2000.dnsshield.service

import io.github.xiangwang2000.dnsshield.data.BypassedApp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/** Keep package names and exception messages out of system diagnostics. */
internal suspend fun applyVpnAppExclusions(
    apps: List<BypassedApp>,
    isCurrent: () -> Boolean,
    disallow: (String) -> Unit,
    logSummary: (String) -> Unit
): Set<String>? = withContext(Dispatchers.IO) {
    val applied = mutableSetOf<String>()
    var failures = 0
    for (app in apps) {
        currentCoroutineContext().ensureActive()
        if (!isCurrent()) return@withContext null
        if (!app.isBypassed) continue
        try {
            disallow(app.packageName)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            failures++
            continue
        }
        applied.add(app.packageName)
    }
    currentCoroutineContext().ensureActive()
    if (!isCurrent()) return@withContext null
    if (apps.isNotEmpty()) logSummary("VPN app exclusion failures: $failures")
    applied
}
