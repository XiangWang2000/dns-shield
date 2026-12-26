package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import io.github.xiangwang2000.dnsshield.TunnelVpnConsentActivity
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue

/** Shared loopback upstream and TUN client helpers for isolated VPN tunnel instrumentation. */
internal class FakeDnsUpstream : AutoCloseable {
    private val running = AtomicBoolean(true)
    private val socket = DatagramSocket(null).apply {
        reuseAddress = true
        bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
    }
    val port: Int = socket.localPort
    val totalRequests = AtomicInteger()
    val droppedRequests = AtomicInteger()
    val droppedDomains = ConcurrentHashMap.newKeySet<String>()
    val answeredDomains = ConcurrentHashMap.newKeySet<String>()
    val answerGates = ConcurrentHashMap<String, CountDownLatch>()
    @Volatile var failure: Throwable? = null
    @Volatile var delayDomain: String? = null
    @Volatile var delayMillis: Long = 0L
    private val requestCounts = ConcurrentHashMap<String, AtomicInteger>()
    private val thread = Thread(::serve, "vpn-tunnel-fake-dns").apply {
        isDaemon = true
        start()
    }

    fun count(domain: String): Int = requestCounts[domain]?.get() ?: 0

    fun waitForCount(domain: String, expected: Int, timeoutMillis: Long): Boolean {
        val deadline = SystemClock.elapsedRealtime() + timeoutMillis
        while (SystemClock.elapsedRealtime() < deadline) {
            if (count(domain) >= expected) return true
            SystemClock.sleep(10L)
        }
        return count(domain) >= expected
    }

    fun countsJson(): JSONObject = JSONObject().apply {
        requestCounts.toSortedMap().forEach { (domain, count) -> put(domain, count.get()) }
    }

    private fun serve() {
        val buffer = ByteArray(2_048)
        while (running.get()) {
            try {
                val packet = DatagramPacket(buffer, buffer.size)
                socket.receive(packet)
                val query = packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
                val domain = questionName(query)
                totalRequests.incrementAndGet()
                requestCounts.computeIfAbsent(domain) { AtomicInteger() }.incrementAndGet()
                if (droppedDomains.contains(domain)) {
                    droppedRequests.incrementAndGet()
                    continue
                }
                answerGates[domain]?.let { gate ->
                    check(gate.await(95, TimeUnit.SECONDS)) { "Delayed answer gate was never released" }
                }
                val delay = if (delayDomain == domain) delayMillis else 0L
                if (delay > 0L) Thread.sleep(delay)
                val response = buildAnswer(query)
                socket.send(DatagramPacket(response, response.size, packet.address, packet.port))
                answeredDomains.add(domain)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            } catch (exception: Exception) {
                if (running.get()) failure = exception
                return
            }
        }
    }

    override fun close() {
        running.set(false)
        // close() wakes a blocked receive without polling or throwing timeouts while idle.
        socket.close()
        thread.interrupt()
        thread.join(1_000L)
        check(!thread.isAlive) { "Fake DNS upstream did not stop" }
    }

    private fun buildAnswer(query: ByteArray): ByteArray {
        require(query.size >= 17)
        val response = query.copyOf(query.size + 16)
        response[2] = 0x81.toByte()
        response[3] = 0x80.toByte()
        response[6] = 0
        response[7] = 1
        val answer = byteArrayOf(
            0xC0.toByte(), 0x0C,
            0, 1,
            0, 1,
            0, 0, 1, 44,
            0, 4,
            203.toByte(), 0, 113, 7
        )
        System.arraycopy(answer, 0, response, query.size, answer.size)
        return response
    }

    private fun questionName(query: ByteArray): String {
        if (query.size < 13) return "invalid"
        val labels = mutableListOf<String>()
        var offset = 12
        while (offset < query.size) {
            val length = query[offset++].toInt() and 0xFF
            if (length == 0) return labels.joinToString(".").lowercase(Locale.ROOT)
            if (length > 63 || offset + length > query.size) return "invalid"
            labels += String(query, offset, length, Charsets.US_ASCII)
            offset += length
        }
        return "invalid"
    }
}

internal class VpnTunnelFakeUpstreamFixture(private val context: Context) {
    val upstream = FakeDnsUpstream()
    private val preferences =
        context.getSharedPreferences(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_PREFS_NAME, Context.MODE_PRIVATE)
    private val oldHost = preferences.getString(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_UPSTREAM_HOST_KEY, null)
    private val hadPort = preferences.contains(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_UPSTREAM_PORT_KEY)
    private val oldPort = preferences.getInt(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_UPSTREAM_PORT_KEY, -1)

    fun install() {
        check(
            preferences.edit()
                .putString(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_UPSTREAM_HOST_KEY, "127.0.0.1")
                .putInt(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_UPSTREAM_PORT_KEY, upstream.port)
                .commit()
        ) { "Could not persist the loopback-only fake upstream settings." }
    }

    suspend fun cleanup(
        serviceStartRequested: Boolean,
        primaryFailure: Throwable?,
        additionalCleanup: suspend () -> Unit = {}
    ) {
        var cleanupFailure: Throwable? = null
        fun rememberCleanupFailure(failure: Throwable) {
            val previous = cleanupFailure
            if (previous == null) cleanupFailure = failure else previous.addSuppressed(failure)
        }

        if (serviceStartRequested) {
            val stopIntent = Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_STOP)
            try {
                context.startService(stopIntent)
                waitForVpnTunnelLifecycle(VpnLifecycleState.STOPPED, 10_000L)
            } catch (stopFailure: Throwable) {
                try {
                    context.stopService(stopIntent)
                    waitForVpnTunnelLifecycle(VpnLifecycleState.STOPPED, 10_000L)
                } catch (fallbackFailure: Throwable) {
                    stopFailure.addSuppressed(fallbackFailure)
                    rememberCleanupFailure(stopFailure)
                }
            }
        }

        runCatching { upstream.close() }.onFailure(::rememberCleanupFailure)
        if (DnsVpnService.lifecycleStateFlow.value == VpnLifecycleState.STOPPED) {
            val restored = runCatching {
                preferences.edit().apply {
                    if (oldHost == null) remove(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_UPSTREAM_HOST_KEY)
                    else putString(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_UPSTREAM_HOST_KEY, oldHost)
                    if (hadPort) putInt(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_UPSTREAM_PORT_KEY, oldPort)
                    else remove(DnsVpnServiceTestHooks.VPN_TUNNEL_TEST_UPSTREAM_PORT_KEY)
                }.commit()
            }.getOrElse {
                rememberCleanupFailure(it)
                false
            }
            if (!restored) {
                rememberCleanupFailure(IllegalStateException("Could not restore VPN tunnel test upstream preferences."))
            }
        } else {
            rememberCleanupFailure(
                AssertionError("DNS VPN service did not reach STOPPED; its fake upstream settings remain active.")
            )
        }

        try {
            additionalCleanup()
        } catch (failure: Throwable) {
            rememberCleanupFailure(failure)
        }

        cleanupFailure?.let { failure ->
            if (primaryFailure != null) primaryFailure.addSuppressed(failure) else throw failure
        }
    }
}

internal const val VPN_TUNNEL_CONSENT_TIMEOUT_MS = 120_000L

internal fun ensureVpnTunnelConsent(context: Context) {
    if (VpnService.prepare(context) == null) return
    context.startActivity(
        Intent(context, TunnelVpnConsentActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    )
    val deadline = SystemClock.elapsedRealtime() + VPN_TUNNEL_CONSENT_TIMEOUT_MS
    while (SystemClock.elapsedRealtime() < deadline) {
        if (VpnService.prepare(context) == null) return
        SystemClock.sleep(250L)
    }
    assertEquals(
        "Approve the Android VPN consent prompt for the isolated .vpntunneltest package to continue.",
        null,
        VpnService.prepare(context)
    )
}

internal suspend fun waitForVpnTunnelLifecycle(expected: VpnLifecycleState, timeoutMillis: Long) {
    val reached = withTimeoutOrNull(timeoutMillis) {
        DnsVpnService.lifecycleStateFlow.first { state ->
            when {
                state == expected -> true
                // A queued STOP can still finish when startup has already failed.
                state == VpnLifecycleState.FAILED && expected != VpnLifecycleState.STOPPED ->
                    throw AssertionError("DNS VPN service entered FAILED while waiting for $expected")
                else -> false
            }
        }
    }
    if (reached == null) {
        throw AssertionError(
            "Timed out waiting for VPN lifecycle $expected; current=${DnsVpnService.lifecycleStateFlow.value}"
        )
    }
}

internal fun buildVpnTunnelDnsQuery(domain: String, transactionId: Int): ByteArray {
    val labels = domain.split('.')
    require(labels.all { it.isNotEmpty() && it.length <= 63 })
    val question = labels.flatMap { label ->
        listOf(label.length.toByte()) + label.toByteArray(Charsets.US_ASCII).toList()
    }.toByteArray() + byteArrayOf(0, 0, 1, 0, 1)
    val query = ByteArray(12 + question.size)
    query[0] = (transactionId ushr 8).toByte()
    query[1] = transactionId.toByte()
    query[2] = 0x01
    query[5] = 0x01
    System.arraycopy(question, 0, query, 12, question.size)
    return query
}

internal fun vpnTunnelResponseCode(response: ByteArray): Int {
    assertTrue("DNS response is too short.", response.size >= 4)
    return response[3].toInt() and 0x0F
}

internal fun sendVpnTunnelDnsQuery(domain: String, transactionId: Int, timeoutMillis: Int = 7_000): ByteArray {
    val query = buildVpnTunnelDnsQuery(domain, transactionId)
    DatagramSocket().use { socket ->
        socket.soTimeout = timeoutMillis
        socket.send(DatagramPacket(query, query.size, InetAddress.getByName(DnsVpnService.DUMMY_DNS_IP), 53))
        val buffer = ByteArray(2_048)
        val response = DatagramPacket(buffer, buffer.size)
        socket.receive(response)
        val payload = response.data.copyOfRange(response.offset, response.offset + response.length)
        assertEquals(
            "DNS transaction ID was rewritten.",
            transactionId,
            ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
        )
        return payload
    }
}

internal fun assertVpnTunnelDnsAnswer(response: ByteArray) {
    assertTrue("DNS response is too short.", response.size >= 12)
    assertTrue("Expected DNS QR bit.", (response[2].toInt() and 0x80) != 0)
    assertEquals("Expected NOERROR.", 0, vpnTunnelResponseCode(response))
    assertEquals("Expected one answer record.", 1, unsignedShort(response, 6))
}

internal fun awaitVpnTunnelRcode(
    domain: String,
    expected: Int,
    timeoutMillis: Long = 15_000L,
    transactionId: Int = 0x9100
): ByteArray {
    val deadline = SystemClock.elapsedRealtime() + timeoutMillis
    var lastRcode: Int? = null
    while (SystemClock.elapsedRealtime() < deadline) {
        try {
            val response = sendVpnTunnelDnsQuery(domain, transactionId)
            lastRcode = vpnTunnelResponseCode(response)
            if (lastRcode == expected) return response
        } catch (_: SocketTimeoutException) {
            // Tunnel startup or policy reload may still be in progress.
        }
        SystemClock.sleep(50L)
    }
    throw AssertionError("Expected DNS RCODE $expected through the VPN. Last response RCODE was $lastRcode.")
}

internal fun unsignedShort(bytes: ByteArray, offset: Int): Int =
    ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)
