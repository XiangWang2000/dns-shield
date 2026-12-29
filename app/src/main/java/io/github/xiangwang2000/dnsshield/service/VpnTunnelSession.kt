package io.github.xiangwang2000.dnsshield.service

import android.os.ParcelFileDescriptor
import io.github.xiangwang2000.dnsshield.logError
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.TAG
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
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
    private val startup = TunnelTcpStartup()
    private val route = CompletableDeferred<Deferred<Unit>?>()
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

    suspend fun awaitTcpStartup() {
        tunnelScope.launch {
            runOnTunnelReaderThread { runTunnel() }
        }.invokeOnCompletion { cause ->
            startup.endedBeforeReady(cause)
        }
        startup.awaitReady()
    }

    fun beginReading(startupNetworkReady: Deferred<Unit>?) {
        route.complete(startupNetworkReady)
    }

    fun cancel(): Job {
        synchronized(tcpRuntimeLock) { tcpRuntime }?.requestStop()
        job.cancel()
        // Closing the channel wakes a pending read on API 26. Closing just the PFD does not.
        runCatching { inputOwner.stop() }
            .onFailure { logError(TAG, "Error waking tunnel input during shutdown", it) }
        return job
    }

    private suspend fun runTunnel() {
        var tcp: NativeDnsTcpRuntime? = null
        runVpnTunnelReader(
            openInput = {
                inputOwner.open { Channels.newInputStream(FileInputStream(descriptor.fileDescriptor).channel) }
            },
            openOutput = { FileOutputStream(descriptor.fileDescriptor) },
            isActive = { job.isActive && dns.isVpnRunning && generation == dns.tunnelGeneration },
            onOutputOpened = { outputStream ->
                synchronized(tcpRuntimeLock) {
                    if (job.isActive && generation == dns.tunnelGeneration) {
                        NativeDnsTcpRuntime(
                            handler = { payload, send -> kotlinx.coroutines.runBlocking { packetHandler.handleTcpQuery(payload, send) } },
                            sendPacket = { packet, length ->
                                synchronized(outputStream) { outputStream.write(packet, 0, length) }
                            },
                            onFailure = {
                                startup.nativeFailed()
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
                currentCoroutineContext().ensureActive()
                check(tcp != null)
                startup.ready()
                // Do not consume queued packets before the initial network fence settles.
                route.await()?.let { ready ->
                    withTimeoutOrNull(NETWORK_CHANGE_DEBOUNCE_MS) { ready.await() }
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
            onEnded = { failure, cause ->
                runCatching { inputOwner.stop() }
                    .onFailure { logError(TAG, "Error releasing ended tunnel input", it) }
                if (!startup.endedBeforeReady(cause)) {
                    enqueueLifecycleCommand(LifecycleCommand.TunnelEnded(generation, descriptor, failure))
                }
            }
        )
    }
}

// A native thread may exit before start() returns or while the main dispatcher is resuming.
internal class TunnelTcpStartup {
    private val started = CompletableDeferred<Unit>()
    @Volatile private var failed = false

    fun nativeFailed() {
        failed = true
        endedBeforeReady(null)
    }

    fun endedBeforeReady(cause: Throwable?): Boolean =
        !started.isCompleted && started.completeExceptionally(IOException("Tunnel ended during TCP startup", cause))

    fun ready() {
        started.complete(Unit)
    }

    suspend fun awaitReady() {
        started.await()
        if (failed) throw IOException("Native TCP stack exited during startup")
    }
}
