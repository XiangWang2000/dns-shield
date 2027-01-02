package io.github.xiangwang2000.dnsshield.service

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.retryWhen

internal class LocalBlocklistObservationState {
    private val lock = Any()
    private val _restartGeneration = MutableStateFlow(0L)
    val restartGeneration: StateFlow<Long> = _restartGeneration.asStateFlow()
    private var stopped = false

    fun markStarted() = synchronized(lock) {
        stopped = false
    }

    fun markStopped() = synchronized(lock) {
        stopped = true
    }

    fun resumeIfStopped(beforeResume: () -> Unit): Boolean = synchronized(lock) {
        if (!stopped) return@synchronized false
        beforeResume()
        stopped = false
        _restartGeneration.value += 1
        true
    }
}

internal fun localBlocklistObservationRetryDelayMillis(attempt: Long): Long? = when (attempt) {
    0L -> 250L
    1L -> 500L
    2L -> 1_000L
    else -> null
}

internal fun <T> Flow<T>.retryLocalBlocklistObservation(
    wait: suspend (Long) -> Unit = { delay(it) }
): Flow<T> = retryWhen { cause, attempt ->
    if (cause is CancellationException) throw cause
    val delayMillis = localBlocklistObservationRetryDelayMillis(attempt) ?: return@retryWhen false
    wait(delayMillis)
    true
}
