package io.github.xiangwang2000.dnsshield.service

import io.github.xiangwang2000.dnsshield.blocking.DomainNameNormalizer
import java.util.Collections
import java.util.LinkedHashMap
import java.util.function.LongSupplier
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Retains facts in the background, copying snapshots only for foreground publication. */
internal class DnsDecisionEventBuffer(
    private val scope: CoroutineScope,
    private val publish: (List<DnsDecisionEvent>) -> Unit,
    private val capacity: Int = 100,
    private val currentTimeMillis: LongSupplier = LongSupplier(System::currentTimeMillis),
    private val awaitBatch: suspend () -> Unit = { delay(300L) }
) {
    // Mutable only under lock. Previously published snapshots never share mutable state.
    private class PendingEvent(
        val id: Long,
        val domain: String,
        var decision: DnsDecision,
        var reason: DnsDecisionReason,
        var time: Long
    ) {
        var count = 1L
        private var published: DnsDecisionEvent? = null

        fun record(decision: DnsDecision, reason: DnsDecisionReason, time: Long) {
            this.decision = decision
            this.reason = reason
            this.time = time
            count++
        }

        fun snapshot(): DnsDecisionEvent {
            published?.let { if (it.recordCount == count) return it }
            return DnsDecisionEvent(id, domain, decision, reason, time, count).also { published = it }
        }
    }

    private val lock = Any()
    private val events = LinkedHashMap<String, PendingEvent>(capacity, 0.75f, true)
    private var nextId = 0L
    private var foreground = false
    private var dirty = false
    private var batchJob: Job? = null
    private var batchToken = 0L

    init { require(capacity > 0) }

    fun record(
        domain: String,
        reason: DnsDecisionReason,
        decision: DnsDecision = DnsDecision.BLOCK
    ) = synchronized(lock) {
        // Only normalized, validated names can already be keys. An access also refreshes LRU order.
        val direct = events[domain]
        if (direct != null) {
            direct.record(decision, reason, currentTimeMillis.asLong)
        } else {
            val key = DomainNameNormalizer.normalizeQuery(domain) ?: return@synchronized
            val normalized = if (key != domain) events[key] else null
            val now = currentTimeMillis.asLong
            if (normalized == null) events[key] = PendingEvent(++nextId, key, decision, reason, now)
            else normalized.record(decision, reason, now)
        }
        if (events.size > capacity) {
            val oldest = events.entries.iterator()
            val _ = oldest.next()
            oldest.remove()
        }
        dirty = true
        if (foreground && batchJob == null) scheduleBatch()
    }

    fun setForeground(value: Boolean) = synchronized(lock) {
        if (foreground == value) return@synchronized
        foreground = value
        cancelBatch()
        if (foreground) {
            dirty = false
            publishSnapshot()
        }
    }

    fun clear() = synchronized(lock) {
        cancelBatch()
        events.clear()
        dirty = false
        publish(emptyList())
    }

    private fun cancelBatch() {
        batchToken++
        batchJob?.cancel()
        batchJob = null
    }

    private fun scheduleBatch() {
        val token = ++batchToken
        batchJob = scope.launch(start = CoroutineStart.LAZY) {
            awaitBatch()
            synchronized(lock) {
                if (token != batchToken || !foreground) return@synchronized
                batchJob = null
                if (dirty) {
                    dirty = false
                    publishSnapshot()
                }
            }
        }
        batchJob?.start()
    }

    private fun publishSnapshot() {
        // The same lock serializes clear(), visibility changes and publication.
        val snapshot = events.values.mapTo(ArrayList(events.size)) { it.snapshot() }
        Collections.reverse(snapshot)
        publish(Collections.unmodifiableList(snapshot))
    }
}
