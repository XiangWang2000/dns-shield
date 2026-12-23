package io.github.xiangwang2000.dnsshield.service

import java.util.ArrayDeque
import kotlinx.coroutines.channels.Channel

/**
 * A bounded keyed FIFO for service lifecycle work. Producers never suspend.
 * It preserves every offer in FIFO order while space remains. At saturation,
 * it compacts queued work and the incoming item to the latest occurrence of
 * each configured key, in the order those retained occurrences arrived.
 * Callers must account for every previously queued value in [OfferResult.discarded].
 *
 * Optional merge policies can preserve dominant payload data for a key. The
 * retained merged value occupies the position of that key's latest occurrence.
 * Capacity must cover the finite key set so saturation can always compact to
 * a bounded set of retained items without blocking or dropping the incoming
 * offer.
 */
internal class VpnLifecycleMailbox<T : Any, K : Any>(
    private val capacity: Int,
    private val keys: Set<K>,
    private val keyOf: (T) -> K,
    private val mergeOnSaturation: Map<K, (T, T) -> T> = emptyMap()
) {
    internal enum class OfferState {
        Enqueued,
        Compacted,
        Closed
    }

    internal data class OfferResult<T>(
        val state: OfferState,
        val retained: T? = null,
        val discarded: List<T> = emptyList()
    ) {
        val accepted: Boolean get() = state != OfferState.Closed
    }

    private data class Entry<T, K>(val value: T, val key: K)

    private val lock = Any()
    private val entries = ArrayDeque<Entry<T, K>>()
    private val wakeups = Channel<Unit>(Channel.CONFLATED)
    private var closed = false

    init {
        require(capacity > 0) { "Lifecycle mailbox capacity must be positive" }
        require(keys.isNotEmpty()) { "Lifecycle mailbox needs at least one command key" }
        require(capacity >= keys.size) { "Capacity must cover every command key" }
        require(mergeOnSaturation.keys.all(keys::contains)) { "A merge policy uses an unknown command key" }
    }

    /** Appends without blocking. On saturation, retains the latest item for each finite command key. */
    fun offer(value: T): OfferResult<T> = synchronized(lock) {
        if (closed) return@synchronized OfferResult(OfferState.Closed)
        val key = keyOf(value)
        require(key in keys) { "Lifecycle command key is not configured: $key" }

        if (entries.size < capacity) {
            entries.addLast(Entry(value, key))
            wakeups.trySend(Unit)
            return@synchronized OfferResult(OfferState.Enqueued, retained = value)
        }

        val allEntries = entries.toList() + Entry(value, key)
        val latestByKey = HashMap<K, Pair<Int, T>>()
        allEntries.forEachIndexed { index, entry ->
            val previous = latestByKey[entry.key]
            val merged = if (previous == null) {
                entry.value
            } else {
                mergeOnSaturation[entry.key]?.invoke(previous.second, entry.value) ?: entry.value
            }
            latestByKey[entry.key] = index to merged
        }

        val retainedIndexes = latestByKey.values.mapTo(HashSet()) { it.first }
        val discarded = entries.mapIndexedNotNull { index, entry ->
            entry.value.takeUnless { index in retainedIndexes }
        }
        entries.clear()
        allEntries.forEachIndexed { index, entry ->
            if (index in retainedIndexes) {
                entries.addLast(Entry(latestByKey.getValue(entry.key).second, entry.key))
            }
        }
        check(entries.size <= capacity) { "Lifecycle mailbox compaction exceeded capacity" }
        wakeups.trySend(Unit)
        OfferResult(
            state = OfferState.Compacted,
            retained = latestByKey.getValue(key).second,
            discarded = discarded
        )
    }

    /** Returns queued work in FIFO order, or null once closed and drained. */
    suspend fun receive(): T? {
        while (true) {
            val wakeup = wakeups.receiveCatching()
            val entry = synchronized(lock) {
                entries.pollFirst()?.also {
                    if (entries.isNotEmpty() && !closed) wakeups.trySend(Unit)
                }
            }
            if (entry != null) return entry.value
            if (wakeup.isClosed) return null
        }
    }

    fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            wakeups.close()
        }
    }

    internal fun pendingCount(): Int = synchronized(lock) { entries.size }
}
