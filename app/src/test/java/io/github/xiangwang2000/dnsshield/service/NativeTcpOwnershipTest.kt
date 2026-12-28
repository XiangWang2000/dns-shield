package io.github.xiangwang2000.dnsshield.service

import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class NativeTcpOwnershipTest {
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
