package io.github.xiangwang2000.dnsshield.service

import io.github.xiangwang2000.dnsshield.data.BypassedApp
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class VpnAppExclusionsTest {
    @Test
    fun failureReportsOnlyACountAndDoesNotSkipTheNextApp() = runBlocking {
        val missing = BypassedApp("test.private.missing", "Private app")
        val installed = BypassedApp("test.installed", "Installed")
        val diagnostics = mutableListOf<String>()

        val packages = applyVpnAppExclusions(
            apps = listOf(missing, BypassedApp("test.disabled", "Disabled", isBypassed = false), installed),
            isCurrent = { true },
            disallow = { name ->
                if (name == missing.packageName) throw IllegalArgumentException("Unknown package: $name")
            },
            logSummary = { diagnostics += it }
        )

        assertEquals(setOf(installed.packageName), packages)
        assertEquals(listOf("VPN app exclusion failures: 1"), diagnostics)
    }

    @Test
    fun generationChangeStopsBeforeApplyingRemainingExclusions() = runBlocking {
        val apps = listOf(
            BypassedApp("test.first", "First"),
            BypassedApp("test.second", "Second")
        )
        val applied = mutableListOf<String>()
        var current = true

        val packages = applyVpnAppExclusions(
            apps = apps,
            isCurrent = { current },
            disallow = { name ->
                applied += name
                current = false
            },
            logSummary = { error("A superseded start must not log completion") }
        )

        assertNull(packages)
        assertEquals(listOf("test.first"), applied)
    }

    @Test
    fun oneHundredAndOneThousandExclusionsArePreparedOffCallerThread() = runBlocking {
        val caller = Thread.currentThread()

        for (count in listOf(100, 1_000)) {
            var processed = 0
            val workers = mutableSetOf<Thread>()
            val packages = applyVpnAppExclusions(
                apps = (0 until count).map { BypassedApp("test.app$it", "App $it") },
                isCurrent = { true },
                disallow = { packageName ->
                    workers += Thread.currentThread()
                    assertTrue(packageName.startsWith("test.app"))
                    processed++
                },
                logSummary = {}
            )

            assertEquals(count, processed)
            assertEquals(count, packages?.size)
            assertTrue(workers.isNotEmpty() && caller !in workers)
        }
    }

    @Test
    fun generationChangesStopLargeListsAtTheNextItem() = runBlocking {
        for (count in listOf(100, 1_000)) {
            val stopAfter = count / 2
            var processed = 0
            val packages = applyVpnAppExclusions(
                apps = (0 until count).map { BypassedApp("test.app$it", "App $it") },
                isCurrent = { processed < stopAfter },
                disallow = { processed++ },
                logSummary = { error("A superseded start must not log completion") }
            )

            assertNull(packages)
            assertEquals(stopAfter, processed)
        }
    }

    @Test
    fun coroutineCancellationStopsLargeListsAtTheNextItem() = runBlocking {
        for (count in listOf(100, 1_000)) {
            val stopAfter = count / 2
            var processed = 0
            lateinit var job: Job
            job = launch {
                applyVpnAppExclusions(
                    apps = (0 until count).map { BypassedApp("test.app$it", "App $it") },
                    isCurrent = { true },
                    disallow = {
                        processed++
                        if (processed == stopAfter) job.cancel()
                    },
                    logSummary = { error("A cancelled start must not log completion") }
                )
            }
            job.join()

            assertTrue(job.isCancelled)
            assertEquals(stopAfter, processed)
        }
    }
}
