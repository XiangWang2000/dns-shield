package io.github.xiangwang2000.dnsshield.service

import android.os.ParcelFileDescriptor
import io.github.xiangwang2000.dnsshield.logError
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.TAG
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.channels.Channels
import kotlinx.coroutines.*

/** The job owns one TUN descriptor until its reader and all DNS children have exited. */
internal class VpnTunnelSession(
    val descriptor: ParcelFileDescriptor,
    private val dns: VpnDnsSession,
    parent: Job,
    private val enqueueLifecycleCommand: (LifecycleCommand) -> Unit
) {
    private val inputOwner = VpnTunnelInputOwner()
    private val generation = dns.beginSession()
    private val job = SupervisorJob(parent)
    private val tunnelScope = CoroutineScope(job + Dispatchers.IO)
    private val tcpRuntimeLock = Any()
    private var tcpRuntime: NativeDnsTcpRuntime? = null
    private val packetHandler = VpnDnsPacketHandler { packet, receivedAtNanos, writer ->
        dns.queries.handleDnsQuery(tunnelScope, packet, receivedAtNanos, writer)
    }

    init {
        job.invokeOnCompletion {
            runCatching { inputOwner.stop() }
                .onFailure { logError(TAG, "Error releasing tunnel input", it) }
            runCatching { descriptor.close() }
                .onFailure { logError(TAG, "Error closing completed tunnel descriptor", it) }
        }
    }

    fun start(startupNetworkReady: Deferred<Unit>?) {
        tunnelScope.launch {
            // Keep startup packets in the TUN until the first route fence has settled.
            // Taking DNS snapshots sooner could let initial callbacks cancel those queries.
            if (startupNetworkReady != null) {
                withTimeoutOrNull(NETWORK_CHANGE_DEBOUNCE_MS) { startupNetworkReady.await() }
            }
            runOnTunnelReaderThread {
                runTunnel()
            }
        }
    }

    fun cancel(): Job {
        synchronized(tcpRuntimeLock) { tcpRuntime }?.requestStop()
        job.cancel()
        // Closing the channel wakes a pending read on API 26. Closing just the PFD does not.
        runCatching { inputOwner.stop() }
            .onFailure { logError(TAG, "Error waking tunnel input during shutdown", it) }
        return job
    }

    private fun isCurrent() = job.isActive && dns.isVpnRunning && generation == dns.tunnelGeneration

    private fun runTunnel() {
        var tcp: NativeDnsTcpRuntime? = null
        runVpnTunnelReader(
            openInput = {
                inputOwner.open { Channels.newInputStream(FileInputStream(descriptor.fileDescriptor).channel) }
            },
            openOutput = { FileOutputStream(descriptor.fileDescriptor) },
            isActive = { isCurrent() },
            onOutputOpened = { outputStream ->
                synchronized(tcpRuntimeLock) {
                    if (isCurrent()) {
                        NativeDnsTcpRuntime(
                            handler = { payload, send -> kotlinx.coroutines.runBlocking { packetHandler.handleTcpQuery(payload, send) } },
                            sendPacket = { packet, length ->
                                synchronized(outputStream) { outputStream.write(packet, 0, length) }
                            },
                            onFailure = {
                                // Wake the reader; TunnelEnded owns lifecycle cleanup and the PFD.
                                runCatching { inputOwner.stop() }
                                    .onFailure { logError(TAG, "Error waking failed tunnel input", it) }
                            }
                        ).also { active ->
                            tcpRuntime = active
                            active.start()
                            tcp = active
                        }
                    }
                }
            },
            handlePacket = { buffer, readBytes, outputStream ->
                if (tcp?.offer(buffer, readBytes) != true) packetHandler.handlePacket(buffer, readBytes, outputStream)
            },
            onOutputClosing = {
                val active = synchronized(tcpRuntimeLock) { tcpRuntime.also { tcpRuntime = null } }
                active?.close()
                tcp = null
            },
            onEnded = { failure ->
                runCatching { inputOwner.stop() }
                    .onFailure { logError(TAG, "Error releasing ended tunnel input", it) }
                enqueueLifecycleCommand(
                    LifecycleCommand.TunnelEnded(generation, descriptor, failure)
                )
            }
        )
    }
}
