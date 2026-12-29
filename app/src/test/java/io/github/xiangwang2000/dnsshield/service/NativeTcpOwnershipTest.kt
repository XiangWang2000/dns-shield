package io.github.xiangwang2000.dnsshield.service

import java.io.IOException
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class NativeTcpOwnershipTest {
    @Test
    fun failedNativeInitializationIsReportedAsAnIoFailure() {
        val error = assertFailsWith<IOException> {
            prepareNativeStack { throw UnsatisfiedLinkError("missing JNI binding") }
        }
        assertTrue(error.cause is UnsatisfiedLinkError)
    }

    @Test
    fun earlyNativeExitCannotPublishRunningEvenIfStartReturns() = runBlocking {
        for (beforeReady in listOf(true, false)) {
            val startup = TunnelTcpStartup()
            if (beforeReady) startup.nativeFailed()
            startup.ready()
            if (!beforeReady) startup.nativeFailed()
            assertFailsWith<IOException> { startup.awaitReady() }
        }
    }

    @Test
    fun startupWaitsForThreadExitWithoutReservingTheStack() = runBlocking {
        val owner = NativeTcpOwnership()
        val exit = CountDownLatch(1)
        val thread = thread { exit.await() }
        try {
            assertTrue(owner.tryAcquire())
            assertFalse(owner.release(thread, null))
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { owner.awaitAvailable({ true }) }
            assertFalse(waiting.isCompleted)
            assertFalse(owner.tryAcquire())
            exit.countDown()
            assertTrue(withTimeout(2_000) { waiting.await() })
            assertTrue(owner.tryAcquire())
            assertTrue(owner.release(null, null))
        } finally {
            exit.countDown()
            thread.join(2_000)
        }
    }

    @Test
    fun stopOrSupersedingStartCancelsTheWait() = runBlocking {
        val requests = VpnLifecycleRequestTracker()
        val generation = requests.nextRequest()
        val owner = NativeTcpOwnership()
        assertTrue(owner.tryAcquire())
        val waiting = async(start = CoroutineStart.UNDISPATCHED) {
            owner.awaitAvailable({ requests.isCurrent(generation) })
        }
        requests.nextRequest()
        assertFalse(withTimeout(1_000) { waiting.await() })
        assertFalse(owner.tryAcquire())
        assertTrue(owner.release(null, null))
        assertFalse(owner.awaitAvailable({ requests.isCurrent(generation) }))
    }

    @Test
    fun timeoutAndCancellationNeverStealAnActiveStack() = runBlocking {
        val owner = NativeTcpOwnership()
        assertTrue(owner.tryAcquire())
        assertFalse(owner.awaitAvailable({ true }, timeoutMillis = 60))
        val waiting = async(start = CoroutineStart.UNDISPATCHED) { owner.awaitAvailable({ true }) }
        waiting.cancelAndJoin()
        assertFalse(owner.tryAcquire())
        assertTrue(owner.release(null, null))
        assertTrue(owner.awaitAvailable({ true }))
    }

    @Test
    fun lateShutdownFencesNewStartsUntilBothThreadsHaveExited() {
        val ownership = NativeTcpOwnership()
        val nativeStop = CountDownLatch(1)
        val outputStop = CountDownLatch(1)
        val native = thread { nativeStop.await() }
        val output = thread { outputStop.await() }
        try {
            assertTrue(ownership.tryAcquire())
            assertFalse(ownership.tryAcquire())
            assertFalse(ownership.release(native, output))
            assertFalse(ownership.tryAcquire())
            nativeStop.countDown()
            native.join(5000)
            assertFalse(native.isAlive)
            assertFalse(ownership.tryAcquire())
            outputStop.countDown()
            output.join(5000)
            assertTrue(ownership.tryAcquire())
            assertTrue(ownership.release(null, null))
            assertTrue(ownership.tryAcquire())
        } finally {
            nativeStop.countDown()
            outputStop.countDown()
        }
    }
}
