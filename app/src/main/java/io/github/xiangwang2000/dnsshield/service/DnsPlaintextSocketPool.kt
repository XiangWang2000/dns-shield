package io.github.xiangwang2000.dnsshield.service

import java.io.Closeable
import java.util.concurrent.TimeUnit

/**
 * Exclusive, short-lived plaintext sockets. A socket is absent from the idle list
 * throughout a query, including retries. Never multiplex DNS transactions on a socket.
 * A reset invalidates checked-out entries as well as closing idle ones.
 */
internal class DnsPlaintextSocketPool<S : Closeable>(
    private val closed: (S) -> Boolean,
    private val dispose: (Int, S) -> Unit,
    private val nanoTime: () -> Long = System::nanoTime
) {
    internal class Entry<S>(
        val socket: S,
        val endpoint: DnsUdpUpstreamEndpoint,
        val resolverId: Int,
        private val resolverGeneration: Int,
        private val networkGeneration: Long,
        private val session: Long,
        val epoch: Long,
        private val created: Long
    ) {
        // Reserve a second ID for a possible failover on the final checkout.
        private val ids = IntArray(MAX_SENDS + 1)
        private var sent = 0
        val reused get() = sent != 0
        var receiveBuffer: ByteArray? = null

        fun matches(state: DnsStateSnapshot, target: DnsUdpUpstreamEndpoint) =
            endpoint == target && resolverId == state.server.id &&
                resolverGeneration == state.resolverGeneration &&
                networkGeneration == state.underlyingNetworkGeneration &&
                session == state.sessionGeneration

        fun reusable(now: Long) = sent in 1 until MAX_SENDS && now - created < MAX_AGE_NANOS

        // A delayed duplicate must never match a later lookup on the same local port.
        fun nextId(): Int {
            check(sent < ids.size)
            while (true) {
                val id = DnsMessageValidator.nextPlaintextTransactionId()
                if ((0 until sent).none { ids[it] == id }) {
                    ids[sent++] = id
                    return id
                }
            }
        }
    }

    private val idle = ArrayList<Entry<S>>(MAX_IDLE)
    private var epoch = 0L

    fun acquire(
        state: DnsStateSnapshot,
        target: DnsUdpUpstreamEndpoint,
        fresh: Boolean,
        open: () -> S
    ): Entry<S> {
        var stale: ArrayList<Entry<S>>? = null
        var reusable: Entry<S>? = null
        val generation = synchronized(idle) {
            if (!fresh) {
                val now = nanoTime()
                val iterator = idle.iterator()
                while (iterator.hasNext()) {
                    val entry = iterator.next()
                    if (closed(entry.socket) || !entry.reusable(now)) {
                        iterator.remove()
                        (stale ?: ArrayList<Entry<S>>().also { stale = it }).add(entry)
                    } else if (entry.matches(state, target)) {
                        iterator.remove()
                        reusable = entry
                        break
                    }
                }
            }
            epoch
        }
        stale?.let(::closeRetired)
        reusable?.let { return it }
        // Protect, connect and all other potentially blocking I/O run outside the pool lock.
        return Entry(open(), target, state.server.id, state.resolverGeneration,
            state.underlyingNetworkGeneration, state.sessionGeneration, generation, nanoTime())
    }

    fun release(entry: Entry<S>, reusable: Boolean) {
        if (reusable && !closed(entry.socket) && entry.reusable(nanoTime())) {
            synchronized(idle) {
                if (entry.epoch == epoch && idle.size < MAX_IDLE) {
                    idle.add(entry)
                    return
                }
            }
        }
        dispose(entry.resolverId, entry.socket)
    }

    fun retireIdle(): List<Entry<S>> = synchronized(idle) {
        epoch++
        idle.toList().also { idle.clear() }
    }

    fun closeRetired(entries: List<Entry<S>>) {
        entries.forEach { dispose(it.resolverId, it.socket) }
    }

    fun reset() = closeRetired(retireIdle())

    private companion object {
        const val MAX_IDLE = 4
        const val MAX_SENDS = 8
        val MAX_AGE_NANOS = TimeUnit.SECONDS.toNanos(2)
    }
}
