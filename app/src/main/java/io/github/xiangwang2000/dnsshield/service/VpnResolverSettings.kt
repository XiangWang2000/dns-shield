package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import io.github.xiangwang2000.dnsshield.BuildConfig
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.AppDatabase
import io.github.xiangwang2000.dnsshield.data.BypassedApp
import io.github.xiangwang2000.dnsshield.data.DnsResolverMode
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.logError
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.TAG
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.addLog
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.testHooks
import kotlinx.coroutines.*

internal fun defaultDnsServer() = DnsServer(
    name = "Google DNS",
    primaryIp = "8.8.8.8",
    secondaryIp = "8.8.4.4",
    allowPlaintextFallback = false
)

/** Applies only settings whose revision is still current after the Room read. */
internal class VpnResolverSettings(
    private val context: Context,
    private val dns: VpnDnsSession
) {
    suspend fun loadForStart(isCurrent: () -> Boolean): List<BypassedApp>? {
        while (true) {
            yield()
            if (!isCurrent()) return null
            ResolverCommandRuntime.coordinator.awaitPriorCommands()
            val resolverRevision = ResolverCommandRuntime.revisions.current()
            val (activeServer, bypassedApps) = withContext(Dispatchers.IO) {
                val database = AppDatabase.getDatabase(context)
                database.dnsDao().getActiveDnsServer() to database.dnsDao().getBypassedAppsList()
            }
            if (!isCurrent()) return null
            val testUpstream = testHooks.upstreamOverride(context)
            val candidate = if (testUpstream != null) DnsServer(
                name = "VPN tunnel loopback DNS",
                primaryIp = testUpstream.first,
                secondaryIp = testUpstream.first,
                allowPlaintextFallback = true
            ) else activeServer ?: defaultDnsServer()
            val applied = ResolverCommandRuntime.revisions.applyIfCurrent(resolverRevision) {
                VpnRuntimeState.applyStoredPlaintextFallbackPolicy(
                    candidate.id,
                    resolverRevision,
                    candidate.allowPlaintextFallback
                )
                dns.updateResolverState(candidate, testUpstream?.second ?: BuildConfig.DNS_UPSTREAM_PORT)
                VpnRuntimeState.transport.value = DnsTransportStatus.IDLE
                val label = resolverDisplayName(candidate)
                VpnRuntimeState.activeDns.value = label
                addLog(context.getString(R.string.vpn_resolver_loaded, label))
                true
            } == true
            if (applied) return bypassedApps
        }
    }

    suspend fun applyUpdate(command: LifecycleCommand.UpdateDns) {
        try {
            command.queueBarrier.await()
            val applied = ResolverCommandRuntime.serviceFence.applyLatestActive(
                command = command.command,
                readActive = {
                    withContext(Dispatchers.IO) {
                        AppDatabase.getDatabase(context)
                            .dnsDao()
                            .getActiveDnsServer()
                    }
                },
                apply = { server ->
                    VpnRuntimeState.applyStoredPlaintextFallbackPolicy(
                        server.id,
                        command.command.revision,
                        server.allowPlaintextFallback
                    )
                    if (dns.server != server) dns.updateResolverState(server)
                    val label = resolverDisplayName(server)
                    VpnRuntimeState.activeDns.value = label
                    addLog(context.getString(R.string.vpn_resolver_applied, label))
                }
            )
            if (applied == false) {
                addLog(context.getString(R.string.vpn_active_resolver_missing))
            }
        } catch (exception: CancellationException) {
            throw exception
        } catch (exception: Exception) {
            logError(TAG, "Failed to apply queued DNS update", exception)
        }
    }

    fun refreshLabel() {
        VpnRuntimeState.activeDns.value = resolverDisplayName(dns.server)
    }

    private fun resolverDisplayName(server: DnsServer): String =
        if (server.resolverMode == DnsResolverMode.SYSTEM) context.getString(R.string.resolver_system_dns)
        else "${server.name} (${server.primaryIp})"
}
