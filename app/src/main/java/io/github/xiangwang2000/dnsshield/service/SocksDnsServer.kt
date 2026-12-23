package io.github.xiangwang2000.dnsshield.service

import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.security.SecureRandom
import java.util.PriorityQueue
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException

/**
 * Authenticated loopback SOCKS5 endpoint for native TCP DNS clients.
 * Each connection can send multiple length-prefixed DNS messages.
 */
internal class SocksDnsServer(
    private val handler: (ByteArray, (ByteArray) -> Unit) -> Unit,
    private val maxSessions: Int = 32,
    private val idleTimeoutMillis: Int = 10_000
) : AutoCloseable {
    val username: String = randomHexCredential()
    val password: String = randomHexCredential()

    private val stopped = AtomicBoolean(false)
    private val sessionSlots = Semaphore(maxSessions)
    private val sessions = ConcurrentHashMap.newKeySet<Session>()
    private val workers = ThreadPoolExecutor(
        maxSessions,
        maxSessions,
        0L,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(maxSessions),
        daemonThreadFactory("socks-dns-worker"),
        ThreadPoolExecutor.AbortPolicy()
    )
    private val watchdogLock = ReentrantLock()
    private val watchdogChanged = watchdogLock.newCondition()
    private val deadlineQueue = PriorityQueue<Session>(compareBy { it.deadlineNanos })
    private var watchdogThread: Thread? = null
    private val lifecycleLock = Any()

    @Volatile
    private var listener: ServerSocketChannel? = null

    @Volatile
    private var boundPort: Int? = null

    val port: Int
        get() = checkNotNull(boundPort) { "SocksDnsServer has not been started" }

    init {
        require(maxSessions > 0) { "maxSessions must be positive" }
        require(idleTimeoutMillis > 0) { "idleTimeoutMillis must be positive" }
    }

    fun start() {
        synchronized(lifecycleLock) {
            check(!stopped.get()) { "SocksDnsServer is closed" }
            check(listener == null) { "SocksDnsServer has already been started" }
            val server = ServerSocketChannel.open()
            try {
                server.configureBlocking(true)
                server.socket().bind(InetSocketAddress(LOOPBACK, 0), maxSessions)
                listener = server
                boundPort = server.socket().localPort
                startWatchdog()
                daemonThreadFactory("socks-dns-accept").newThread { acceptLoop(server) }.start()
            } catch (failure: Throwable) {
                closeQuietly(server)
                listener = null
                boundPort = null
                throw failure
            }
        }
    }

    override fun close() {
        synchronized(lifecycleLock) {
            if (!stopped.compareAndSet(false, true)) return
            listener?.let(::closeQuietly)
            watchdogLock.lock()
            try {
                watchdogChanged.signalAll()
            } finally {
                watchdogLock.unlock()
            }
            watchdogThread?.interrupt()
            sessions.forEach(Session::close)
            workers.shutdownNow()
        }
    }

    private fun acceptLoop(server: ServerSocketChannel) {
        while (!stopped.get()) {
            val channel = try {
                server.accept()
            } catch (failure: IOException) {
                if (stopped.get()) return
                throw failure
            }
            if (stopped.get()) {
                closeQuietly(channel)
                return
            }
            if (!sessionSlots.tryAcquire()) {
                closeQuietly(channel)
                continue
            }

            val session = Session(channel)
            sessions.add(session)
            if (stopped.get()) {
                session.close()
                return
            }
            try {
                workers.execute(session)
            } catch (failure: RejectedExecutionException) {
                session.close()
                if (!stopped.get()) throw failure
            }
        }
    }

    private inner class Session(private val channel: SocketChannel) : Runnable {
        private val socket = channel.socket()
        private val finished = AtomicBoolean(false)
        val isFinished get() = finished.get()
        private val frameReader = DnsTcpFrameReader()
        var deadlineNanos: Long = 0L
        var deadlineQueued: Boolean = false
        var timedOut: Boolean = false

        override fun run() {
            if (finished.get()) return
            try {
                serve()
            } catch (_: TimeoutCancellationException) {
                // A timed-out DNS request ends this client session.
            } catch (_: CancellationException) {
                // Cancellation is expected when the service is stopping.
            } catch (_: InterruptedException) {
                // shutdownNow interrupts blocking upstream work; preserve the worker's status.
                Thread.currentThread().interrupt()
            } catch (_: IOException) {
                // A failed peer or upstream I/O ends this client session.
            } finally {
                finish()
            }
        }

        fun close() = finish()

        private fun serve() {
            try {
                socket.soTimeout = idleTimeoutMillis
            } catch (failure: IOException) {
                if (stopped.get() || socket.isClosed) return
                throw failure
            }

            val input: DataInputStream
            val output: OutputStream
            try {
                input = DataInputStream(socket.getInputStream())
                output = socket.getOutputStream()
            } catch (failure: IOException) {
                if (stopped.get() || socket.isClosed) return
                throw failure
            }

            if (!armDeadline(this)) return
            val authenticated = try {
                try {
                    SocksDnsHandshake.negotiate(input, output, username, password)
                } catch (_: IOException) {
                    false
                }
            } finally {
                clearDeadline(this)
            }
            if (!authenticated) return

            while (!stopped.get() && !socket.isClosed) {
                if (!armDeadline(this)) return
                val query = try {
                    try {
                        frameReader.readFrame(input)
                    } catch (_: IOException) {
                        return
                    }
                } finally {
                    clearDeadline(this)
                } ?: return

                if (!armDeadline(this)) return
                val responseSent = AtomicBoolean(false)
                val peerWriteFailure = AtomicReference<IOException?>()
                try {
                    handler(query) { response ->
                        if (responseSent.compareAndSet(false, true)) {
                            try {
                                writeResponse(response)
                            } catch (failure: IOException) {
                                peerWriteFailure.set(failure)
                                closeQuietly(socket)
                            }
                        }
                    }
                } finally {
                    clearDeadline(this)
                }
                if (peerWriteFailure.get() != null || !responseSent.get()) return
            }
        }

        @Synchronized
        private fun writeResponse(response: ByteArray) {
            DnsTcpFrameCodec.writeFrame(channel, response)
        }

        fun closeIfTimedOut() {
            closeQuietly(socket)
        }

        private fun finish() {
            if (finished.compareAndSet(false, true)) {
                clearDeadline(this)
                closeQuietly(socket)
                sessions.remove(this)
                sessionSlots.release()
            }
        }
    }

    private fun startWatchdog() {
        if (watchdogThread?.isAlive == true) return
        val worker = daemonThreadFactory("socks-dns-watchdog").newThread(::watchdogLoop)
        watchdogThread = worker
        worker.start()
    }

    private fun armDeadline(session: Session): Boolean {
        watchdogLock.lock()
        try {
            if (stopped.get() || session.isFinished || session.timedOut) return false
            if (session.deadlineQueued) deadlineQueue.remove(session)
            session.deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(idleTimeoutMillis.toLong())
            session.deadlineQueued = true
            deadlineQueue.add(session)
            watchdogChanged.signalAll()
            return true
        } finally {
            watchdogLock.unlock()
        }
    }

    private fun clearDeadline(session: Session) {
        watchdogLock.lock()
        try {
            if (session.deadlineQueued) {
                deadlineQueue.remove(session)
                session.deadlineQueued = false
                session.deadlineNanos = 0L
                watchdogChanged.signalAll()
            }
        } finally {
            watchdogLock.unlock()
        }
    }

    private fun watchdogLoop() {
        while (true) {
            val expired = awaitExpiredSession() ?: return
            expired.closeIfTimedOut()
        }
    }

    private fun awaitExpiredSession(): Session? {
        watchdogLock.lock()
        try {
            while (!stopped.get()) {
                val next = deadlineQueue.peek()
                if (next == null) {
                    try {
                        watchdogChanged.await()
                    } catch (_: InterruptedException) {
                        if (stopped.get()) return null
                    }
                    continue
                }

                val remainingNanos = next.deadlineNanos - System.nanoTime()
                if (remainingNanos > 0L) {
                    try {
                        watchdogChanged.awaitNanos(remainingNanos)
                    } catch (_: InterruptedException) {
                        if (stopped.get()) return null
                    }
                    continue
                }

                deadlineQueue.remove()
                next.deadlineQueued = false
                // Mark expiration while holding the queue lock, so the worker cannot arm a later phase.
                next.timedOut = true
                next.deadlineNanos = 0L
                return next
            }
            return null
        } finally {
            watchdogLock.unlock()
        }
    }

    private fun closeQuietly(socket: Socket) {
        try {
            socket.shutdownInput()
        } catch (_: IOException) {
        }
        try {
            socket.shutdownOutput()
        } catch (_: IOException) {
        }
        try {
            socket.close()
        } catch (_: IOException) {
        }
    }

    private fun closeQuietly(server: ServerSocketChannel) {
        try {
            server.close()
        } catch (_: IOException) {
        }
    }

    private fun closeQuietly(channel: SocketChannel) {
        try {
            channel.close()
        } catch (_: IOException) {
        }
    }

    private fun daemonThreadFactory(prefix: String): ThreadFactory {
        val sequence = AtomicInteger()
        return ThreadFactory { task ->
            Thread(task, prefix + "-" + sequence.incrementAndGet()).apply { isDaemon = true }
        }
    }

    private fun randomHexCredential(): String {
        val bytes = ByteArray(CREDENTIAL_BYTES).also(SECURE_RANDOM::nextBytes)
        val chars = CharArray(bytes.size * 2)
        bytes.forEachIndexed { index, byte ->
            val value = byte.toInt() and 0xFF
            chars[index * 2] = HEX[value ushr 4]
            chars[index * 2 + 1] = HEX[value and 0x0F]
        }
        return String(chars)
    }

    private companion object {
        const val CREDENTIAL_BYTES = 24
        const val HEX = "0123456789abcdef"
        val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val SECURE_RANDOM = SecureRandom()
    }
}
