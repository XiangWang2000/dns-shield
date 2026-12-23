package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import io.github.xiangwang2000.dnsshield.R

internal class VpnDnsQueryLogger(private val context: Context) {
    private val backgroundFailureLogLimiter = MonotonicIntervalGate(intervalMillis = 5_000)
    private val successfulTransportLogPolicy = BackgroundDnsLogPolicy()

    fun overloaded(payload: ByteArray) = logFailure {
        context.getString(R.string.vpn_admission_overloaded, DnsLogFormatting.transactionId(payload))
    }

    fun failed(payload: ByteArray, domain: String) = logFailure {
        context.getString(R.string.vpn_query_failed, DnsLogFormatting.transactionId(payload), domain)
    }

    private inline fun logFailure(message: () -> String) {
        if (DnsLogRuntime.isUiForeground || backgroundFailureLogLimiter.tryAcquire()) {
            DnsLogRuntime.addDnsQueryLog(important = true) { message() }
        }
    }

    fun cached(payload: ByteArray, domain: String, size: Int) {
        DnsLogRuntime.addDnsQueryLog {
            context.getString(R.string.vpn_cached_answer, DnsLogFormatting.transactionId(payload), domain, size)
        }
    }

    fun answered(payload: ByteArray, domain: String, size: Int) {
        DnsLogRuntime.addDnsQueryLog {
            context.getString(R.string.vpn_query_answered, DnsLogFormatting.transactionId(payload), domain, size)
        }
    }

    fun blocked(domain: String) {
        DnsLogRuntime.addDnsQueryLog { context.getString(R.string.vpn_query_blocked, domain) }
    }

    fun resolution(transport: DnsTransport, dnsState: DnsStateSnapshot, dnsPayload: ByteArray, domain: String) {
        val logDecision = successfulTransportLogPolicy.recordSuccessfulResolution(
            transport = transport,
            resolverId = dnsState.server.id,
            isForeground = DnsLogRuntime.isUiForeground
        )
        val successMessage = when (logDecision) {
            BackgroundDnsLogPolicy.Decision.None -> null
            BackgroundDnsLogPolicy.Decision.Detail -> {
                when (transport) {
                    DnsTransport.ENCRYPTED_HTTPS ->
                        context.getString(R.string.vpn_log_doh, DnsLogFormatting.transactionId(dnsPayload), domain)
                    DnsTransport.PLAINTEXT_UDP -> if (dnsState.dohEndpoints.isEmpty()) {
                        context.getString(R.string.vpn_log_udp_plaintext, DnsLogFormatting.transactionId(dnsPayload), domain)
                    } else {
                        context.getString(R.string.vpn_log_udp_fallback, DnsLogFormatting.transactionId(dnsPayload), domain)
                    }
                    DnsTransport.PLAINTEXT_TCP ->
                        context.getString(R.string.vpn_log_tcp_plaintext, DnsLogFormatting.transactionId(dnsPayload), domain)
                    DnsTransport.SYSTEM ->
                        context.getString(R.string.vpn_log_system_dns, DnsLogFormatting.transactionId(dnsPayload), domain)
                    DnsTransport.UNAVAILABLE -> error("Unavailable outcomes are not successful resolution logs")
                }
            }
            is BackgroundDnsLogPolicy.Decision.Summary -> {
                val summary = logDecision.summary
                val transportName = when (summary.latestTransport) {
                    DnsTransport.ENCRYPTED_HTTPS -> context.getString(R.string.vpn_transport_doh)
                    DnsTransport.PLAINTEXT_UDP -> context.getString(R.string.vpn_transport_udp)
                    DnsTransport.PLAINTEXT_TCP -> context.getString(R.string.vpn_transport_tcp)
                    DnsTransport.SYSTEM -> context.getString(R.string.resolver_system_dns)
                    DnsTransport.UNAVAILABLE -> error("Unavailable outcomes cannot produce a success summary")
                }
                context.getString(R.string.vpn_transport_summary, summary.coalescedEventCount, summary.latestResolverId, transportName)
            }
        }
        if (successMessage != null) DnsLogRuntime.addLog(successMessage)
    }
}
