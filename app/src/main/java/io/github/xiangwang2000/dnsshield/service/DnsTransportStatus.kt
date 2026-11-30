package io.github.xiangwang2000.dnsshield.service

import android.content.res.Resources
import io.github.xiangwang2000.dnsshield.R

/**
 * Structured upstream transport state.
 *
 * The UI selects both its label and its colour from this enum, so display wording can change
 * without silently changing colour semantics.
 */
enum class DnsTransportStatus {
    IDLE,
    SETTINGS_UPDATED,
    ENCRYPTED_HTTPS,
    PLAINTEXT_UDP,
    PLAINTEXT_TCP,
    SYSTEM,
    UNAVAILABLE_SYSTEM,
    UNAVAILABLE_FALLBACK,
    UNAVAILABLE_STRICT
}

fun DnsTransportStatus.displayText(resources: Resources): String = resources.getString(when (this) {
    DnsTransportStatus.IDLE -> R.string.dashboard_transport_status_idle
    DnsTransportStatus.SETTINGS_UPDATED -> R.string.dashboard_transport_status_settings_updated
    DnsTransportStatus.ENCRYPTED_HTTPS -> R.string.dashboard_transport_status_encrypted
    DnsTransportStatus.PLAINTEXT_UDP,
    DnsTransportStatus.PLAINTEXT_TCP -> R.string.dashboard_transport_status_plaintext
    DnsTransportStatus.SYSTEM -> R.string.dashboard_transport_status_system
    DnsTransportStatus.UNAVAILABLE_SYSTEM -> R.string.dashboard_transport_status_unavailable_system
    DnsTransportStatus.UNAVAILABLE_FALLBACK -> R.string.dashboard_transport_status_unavailable_fallback
    DnsTransportStatus.UNAVAILABLE_STRICT -> R.string.dashboard_transport_status_unavailable_strict
})

fun DnsTransportStatus.technicalDisplayText(resources: Resources): String = resources.getString(when (this) {
    DnsTransportStatus.IDLE -> R.string.dashboard_transport_technical_idle
    DnsTransportStatus.SETTINGS_UPDATED -> R.string.dashboard_transport_technical_settings_updated
    DnsTransportStatus.ENCRYPTED_HTTPS -> R.string.dashboard_transport_technical_encrypted
    DnsTransportStatus.PLAINTEXT_UDP -> R.string.dashboard_transport_technical_udp
    DnsTransportStatus.PLAINTEXT_TCP -> R.string.dashboard_transport_technical_tcp
    DnsTransportStatus.SYSTEM -> R.string.dashboard_transport_technical_system
    DnsTransportStatus.UNAVAILABLE_SYSTEM -> R.string.dashboard_transport_technical_unavailable_system
    DnsTransportStatus.UNAVAILABLE_FALLBACK -> R.string.dashboard_transport_technical_unavailable_fallback
    DnsTransportStatus.UNAVAILABLE_STRICT -> R.string.dashboard_transport_technical_unavailable_strict
})
