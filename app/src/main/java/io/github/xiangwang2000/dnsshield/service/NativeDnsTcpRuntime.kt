package io.github.xiangwang2000.dnsshield.service

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import io.github.xiangwang2000.dnsshield.logError
import io.github.xiangwang2000.dnsshield.logWarning
import java.io.Closeable
import java.io.FileDescriptor
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull

internal object NativeDnsTcp {
    init { System.loadLibrary("dns-shield-tcp") }
    external fun prepare()
    external fun run(config: String, fd: Int): Int
    external fun stop()
}

/** One packet socket feeds the native TCP stack; the service remains the sole TUN reader. */
internal class NativeDnsTcpRuntime(
    handler: (ByteArray, (ByteArray) -> Unit) -> Unit,
    /** Consumes [packet] synchronously. The same buffer is reused after this callback returns. */
    private val sendPacket: (ByteArray, Int) -> Unit,
    private val onFailure: () -> Unit
) : Closeable {
    private val stopping = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private val ownsNative = AtomicBoolean(false)
    private val writeFailureLogged = AtomicBoolean(false)
    private val bridge = SocksDnsServer(handler)
    private val packetFd = FileDescriptor()
    private var stopReader: ParcelFileDescriptor? = null
    private var stopWriter: ParcelFileDescriptor? = null
    @Volatile private var nativeExited = false
    private var nativeThread: Thread? = null
    private var outputThread: Thread? = null

    @Synchronized
    fun start() {
        check(!stopping.get()) { "TCP adapter is closed" }
        check(nativeOwner.tryAcquire()) { "A native TCP stack is already active" }
        ownsNative.set(true)
        val stackSocket = FileDescriptor()
        var stackSocketOpen = false
        var duplicatedStack: ParcelFileDescriptor? = null
        try {
            bridge.start()
            Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM or OsConstants.O_NONBLOCK, 0, packetFd, stackSocket)
            stackSocketOpen = true
            // The external descriptor belongs to this adapter, not to Hev.
            val fd = ParcelFileDescriptor.dup(stackSocket)
            duplicatedStack = fd
            Os.close(stackSocket)
            stackSocketOpen = false
            val config = """
                tunnel:
                  mtu: 1500
                  ipv4: '${DnsVpnAddresses.IPV4_CLIENT}'
                  ipv6: '${DnsVpnAddresses.IPV6_CLIENT}'
                socks5:
                  address: 127.0.0.1
                  port: ${bridge.port}
                  # HEV uses MSG_MORE for both auth writes. Send CONNECT before waiting for replies.
                  pipeline: true
                  username: '${bridge.username}'
                  password: '${bridge.password}'
                misc:
                  # Hev evicts at count >= limit; 33 retains 32 active sessions.
                  max-session-count: 33
                  tcp-buffer-size: 16384
                  connect-timeout: 6000
                  tcp-read-write-timeout: 10000
                  log-level: error
            """.trimIndent()
            val (reader, writer) = ParcelFileDescriptor.createPipe()
            stopReader = reader
            stopWriter = writer
            // A stop racing the end of the previous run may have latched in Hev.
            // Do this before start(), so an immediate stop of this run is never lost.
            prepareNativeStack { NativeDnsTcp.prepare() }
            val native = Thread({
                try {
                    val result = try {
                        NativeDnsTcp.run(config, fd.fd)
                    } finally {
                        nativeExited = true
                    }
                    if (!stopping.get()) {
                        logError("DnsTcp", "Native TCP stack exited: $result")
                        onFailure()
                    }
                } catch (exception: Throwable) {
                    if (!stopping.get()) {
                        logError("DnsTcp", "Native TCP stack failed", exception)
                        onFailure()
                    }
                } finally { fd.close() }
            }, "dns-tcp-stack")
            native.start()
            nativeThread = native
            // The native thread owns the duplicated descriptor from here on.
            duplicatedStack = null
            val output = Thread({
                val packet = ByteArray(1500)
                val data = StructPollfd().apply { this.fd = packetFd; events = OsConstants.POLLIN.toShort() }
                val stop = StructPollfd().apply { this.fd = reader.fileDescriptor; events = OsConstants.POLLIN.toShort() }
                val polls = arrayOf(data, stop)
                try {
                    while (!stopping.get()) {
                        if (Os.poll(polls, -1) <= 0) continue
                        if (stopping.get() || stop.revents.toInt() != 0) break
                        check(data.revents.toInt() and OsConstants.POLLIN != 0) { "TCP packet socket closed" }
                        val count = try {
                            Os.read(packetFd, packet, 0, packet.size)
                        } catch (exception: ErrnoException) {
                            if (exception.errno == OsConstants.EAGAIN) continue
                            throw exception
                        }
                        if (count <= 0) {
                            if (!stopping.get()) {
                                logError("DnsTcp", "Native TCP output reached EOF")
                                onFailure()
                            }
                            break
                        }
                        sendPacket(packet, count)
                    }
                } catch (exception: Exception) {
                    if (!stopping.get()) {
                        logError("DnsTcp", "Native TCP output failed", exception)
                        onFailure()
                    }
                }
            }, "dns-tcp-output")
            outputThread = output
            output.start()
        } catch (exception: Exception) {
            // Caller owns close(), including partial startup. Do not join while
            // the service publication lock is held.
            if (stackSocketOpen) {
                try {
                    Os.close(stackSocket)
                } catch (_: Exception) {
                }
            }
            try {
                duplicatedStack?.close()
            } catch (_: Exception) {
            }
            requestStop()
            throw exception
        }
    }

    /** A full queue drops a TCP packet; TCP retransmission handles backpressure. Never block UDP. */
    fun offer(packet: ByteArray, length: Int): Boolean {
        if (!isDnsTcpPacket(packet, length)) return false
        if (stopping.get()) return true
        try {
            Os.write(packetFd, packet, 0, length)
        } catch (exception: Exception) {
            // Dropping one TCP segment must not tear down the whole TUN reader (and UDP DNS with it).
            val wouldBlock = exception is ErrnoException && exception.errno == OsConstants.EAGAIN
            if (!wouldBlock && !stopping.get() && writeFailureLogged.compareAndSet(false, true)) {
                logWarning("DnsTcp", "Dropping DNS TCP packet after write failure", exception)
            }
        }
        return true
    }

    @Synchronized
    fun requestStop() {
        if (!stopping.compareAndSet(false, true)) return
        // Closing the only writer delivers POLLHUP even if the output thread has not entered poll yet.
        try {
            stopWriter?.close()
        } catch (exception: Exception) {
            logWarning("DnsTcp", "Failed to signal TCP output stop", exception)
        }
        try {
            bridge.close()
        } finally {
            if (nativeThread != null && !nativeExited) {
                try {
                    NativeDnsTcp.stop()
                } catch (failure: LinkageError) {
                    logError("DnsTcp", "Could not signal the native TCP stack", failure)
                }
            }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        try {
            try {
                requestStop()
                nativeThread?.join(10_000)
                outputThread?.join(10_000)
            } finally {
                try {
                    stopReader?.close()
                } finally {
                    if (packetFd.valid()) Os.close(packetFd)
                }
            }
        } finally {
            if (ownsNative.compareAndSet(true, false) && !nativeOwner.release(nativeThread, outputThread)) {
                logWarning("DnsTcp", "Previous TCP stack is still shutting down")
            }
        }
    }

    companion object {
        private val nativeOwner = NativeTcpOwnership()

        suspend fun awaitPreviousExit(isCurrent: () -> Boolean) =
            nativeOwner.awaitAvailable(isCurrent)
    }
}

internal inline fun prepareNativeStack(prepare: () -> Unit) {
    try {
        prepare()
    } catch (failure: LinkageError) {
        throw IOException("Could not initialize the native TCP stack", failure)
    }
}

// Hev owns process-wide state. A late exit after a join timeout must not require a process restart.
internal class NativeTcpOwnership {
    private var active = false
    private var draining = emptyList<Thread>()

    @Synchronized
    private fun available() = !active && draining.none { it.isAlive }

    // A queued STOP changes the request generation before the lifecycle actor can consume it.
    suspend fun awaitAvailable(isCurrent: () -> Boolean, timeoutMillis: Long = 3_000): Boolean {
        if (available()) return isCurrent()
        return withTimeoutOrNull(timeoutMillis) {
            while (isCurrent() && !available()) delay(50)
            isCurrent()
        } ?: false
    }

    @Synchronized
    fun tryAcquire(): Boolean {
        if (!available()) return false
        draining = emptyList()
        active = true
        return true
    }

    @Synchronized
    fun release(native: Thread?, output: Thread?): Boolean {
        check(active)
        draining = listOfNotNull(native, output).filter { it.isAlive }
        active = false
        return draining.isEmpty()
    }
}

private val IPV4_DNS_BYTES = InetAddress.getByName(DnsVpnAddresses.IPV4_DNS).address
private val IPV6_DNS_BYTES = InetAddress.getByName(DnsVpnAddresses.IPV6_DNS).address

internal fun isDnsTcpPacket(packet: ByteArray, readLength: Int): Boolean {
    if (readLength !in 40..1500 || readLength > packet.size) return false
    return when (packet[0].toInt() ushr 4 and 15) {
        4 -> isDnsIpv4TcpPacket(packet, readLength)
        6 -> isDnsIpv6TcpPacket(packet, readLength)
        else -> false
    }
}

private fun isDnsIpv4TcpPacket(packet: ByteArray, readLength: Int): Boolean {
    val headerLength = (packet[0].toInt() and 15) * 4
    if (headerLength < 20 || headerLength > readLength - 20 || readUnsignedShort(packet, 2) != readLength ||
        readUnsignedShort(packet, 6) and 0xbfff != 0 || packet[9].toInt() and 255 != 6 ||
        !matchesAt(packet, 16, IPV4_DNS_BYTES)
    ) return false
    return isDnsTcpHeader(packet, headerLength, readLength)
}

private fun isDnsIpv6TcpPacket(packet: ByteArray, readLength: Int): Boolean {
    if (!matchesAt(packet, 24, IPV6_DNS_BYTES)) return false
    val parsed = Ipv6TransportHeaderParser.parse(packet, readLength)
    return parsed is Ipv6TransportHeaderParseResult.Transport && parsed.protocol == 6 &&
        isDnsTcpHeader(packet, parsed.offset, parsed.totalLength)
}

private fun isDnsTcpHeader(packet: ByteArray, offset: Int, readLength: Int): Boolean {
    if (offset > readLength - 20) return false
    val tcpHeaderLength = (packet[offset + 12].toInt() ushr 4 and 15) * 4
    return readUnsignedShort(packet, offset) != 0 && readUnsignedShort(packet, offset + 2) == DNS_PORT &&
        tcpHeaderLength >= 20 && tcpHeaderLength <= readLength - offset
}

private fun matchesAt(packet: ByteArray, offset: Int, expected: ByteArray): Boolean {
    if (expected.size > packet.size - offset) return false
    for (index in expected.indices) if (packet[offset + index] != expected[index]) return false
    return true
}

private const val DNS_PORT = 53
