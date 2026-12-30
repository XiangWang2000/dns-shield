package io.github.xiangwang2000.dnsshield.service

import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class StartupLocalBlocklistsTest {
    @Test
    fun secondReadSkipsUnchangedListsButObservesImportsAndDisablesDuringStartup() = runBlocking {
        val first = listOf("first.example")
        val replacement = listOf("second.example")
        val startup = StartupLocalBlocklists()
        val original = startup.read(listOf(1L)) { first }.value
        val same = startup.read(listOf(1L)) { error("Duplicate domain scan") }.value
        assertSame(original, same)
        assertTrue(same.shouldBlock(first.single()))

        val changed = startup.read(listOf(2L)) { replacement }.value
        assertTrue(changed.shouldBlock(replacement.single()))
        assertFalse(changed.shouldBlock(first.single()))

        val disabled = startup.read(emptyList()) { error("No active lists") }.value
        assertFalse(disabled.shouldBlock(replacement.single()))
        assertTrue(disabled.shouldBlock("doubleclick.net"))
    }
}
