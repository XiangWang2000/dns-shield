package io.github.xiangwang2000.dnsshield.service

import java.io.IOException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LocalBlocklistObservationRetryTest {
    @Test
    fun retriesStopAfterThreeBoundedBackoffs() {
        assertEquals(250L, localBlocklistObservationRetryDelayMillis(0))
        assertEquals(500L, localBlocklistObservationRetryDelayMillis(1))
        assertEquals(1_000L, localBlocklistObservationRetryDelayMillis(2))
        assertNull(localBlocklistObservationRetryDelayMillis(3))
        assertNull(localBlocklistObservationRetryDelayMillis(4))
    }

    @Test
    fun observationRecoversAfterTransientRoomFailure() = runBlocking {
        var attempts = 0
        val delays = mutableListOf<Long>()
        val snapshots = flow {
            attempts++
            if (attempts < 3) throw IOException("temporary database failure")
            emit("current")
        }.retryLocalBlocklistObservation { delays += it }.toList()

        assertEquals(listOf("current"), snapshots)
        assertEquals(3, attempts)
        assertEquals(listOf(250L, 500L), delays)
    }

    @Test
    fun exhaustedObserverCanBeResumedWithoutRestartingAnActiveObserver() = runBlocking {
        val observation = LocalBlocklistObservationState()
        var attempts = 0
        val delays = mutableListOf<Long>()
        val failed = CompletableDeferred<Unit>()
        val recovered = CompletableDeferred<String>()
        val lifecycle = MutableStateFlow(Unit)
        val job = launch {
            combine(lifecycle, observation.restartGeneration) { _, generation -> generation }
                .collectLatest { generation ->
                    observation.markStarted()
                    try {
                        flow {
                            attempts++
                            if (generation == 0L) throw IOException("database is temporarily unavailable")
                            emit("current policy loaded")
                        }.retryLocalBlocklistObservation { delays += it }.collect { recovered.complete(it) }
                        observation.markStopped()
                    } catch (cancelled: kotlinx.coroutines.CancellationException) {
                        throw cancelled
                    } catch (error: IOException) {
                        observation.markStopped()
                        failed.complete(Unit)
                    }
                }
        }

        try {
            assertFalse(observation.resumeIfStopped { error("Active observation must stay subscribed") })
            withTimeout(2_000L) { failed.await() }
            assertEquals(4, attempts)
            assertEquals(listOf(250L, 500L, 1_000L), delays)
            assertTrue(observation.resumeIfStopped { })
            assertEquals(1L, observation.restartGeneration.value)
            assertFalse(observation.resumeIfStopped { error("Retry was already requested") })
            assertEquals("current policy loaded", withTimeout(2_000L) { recovered.await() })
        } finally {
            job.cancelAndJoin()
        }
    }
}
