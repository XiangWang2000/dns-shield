package io.github.xiangwang2000.dnsshield.service

import io.github.xiangwang2000.dnsshield.data.BypassedApp
import kotlin.test.Test
import kotlin.test.assertEquals

class VpnAppExclusionsTest {
    @Test
    fun failureReportsOnlyACountAndDoesNotSkipTheNextApp() {
        val missing = BypassedApp("test.private.missing", "Private app")
        val installed = BypassedApp("test.installed", "Installed")
        val applied = mutableListOf<BypassedApp>()
        val diagnostics = mutableListOf<String>()

        val packages = applyVpnAppExclusions(
            apps = listOf(missing, installed),
            disallow = { name ->
                if (name == missing.packageName) throw IllegalArgumentException("Unknown package: $name")
            },
            onApplied = { applied += it },
            logSummary = { diagnostics += it }
        )

        assertEquals(setOf(installed.packageName), packages)
        assertEquals(listOf(installed), applied)
        assertEquals(listOf("VPN app exclusion failures: 1"), diagnostics)
    }
}
