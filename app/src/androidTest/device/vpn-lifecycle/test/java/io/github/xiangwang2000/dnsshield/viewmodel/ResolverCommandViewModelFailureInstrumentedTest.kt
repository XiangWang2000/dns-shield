package io.github.xiangwang2000.dnsshield.viewmodel

import android.app.Application
import androidx.lifecycle.ViewModelStore
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.service.DnsVpnService
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Collections

@RunWith(AndroidJUnit4::class)
class ResolverCommandViewModelFailureInstrumentedTest {
    private lateinit var viewModel: DnsVpnViewModel
    private lateinit var waiterScope: CoroutineScope
    private val viewModelStore = ViewModelStore()
    private val waiterFailures = Collections.synchronizedList(mutableListOf<Throwable>())

    @Before
    fun setUp() {
        DnsVpnService.setUiForeground(true)
        DnsVpnService.clearLogs()
        waiterScope = CoroutineScope(
            SupervisorJob() + Dispatchers.IO + CoroutineExceptionHandler { _, failure ->
                waiterFailures += failure
            }
        )
        val application = InstrumentationRegistry.getInstrumentation()
            .targetContext.applicationContext as Application
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            viewModel = DnsVpnViewModel(application)
            viewModelStore.put("resolver-failure-test", viewModel)
            viewModel.resolverCommandWaiterScope = waiterScope
        }
    }

    @After
    fun tearDown() {
        InstrumentationRegistry.getInstrumentation().runOnMainSync { viewModelStore.clear() }
        waiterScope.cancel()
        DnsVpnService.clearLogs()
        DnsVpnService.setUiForeground(false)
    }

    @Test
    fun daoFailuresFromAllThreeEntrancesBecomeVisibleRecoveryLogs() = runBlocking {
        val server = server(9301)
        viewModel.resolverCommandOperations = operations(
            setActive = { throw IllegalStateException("select DAO failure") },
            updateFallback = { _, _ -> throw IllegalStateException("fallback DAO failure") },
            deleteSafely = { throw IllegalStateException("delete DAO failure") },
            dispatch = { _, _ -> error("dispatch must not run after a DAO failure") }
        )

        viewModel.selectDnsServer(server.id)
        viewModel.setPlaintextFallback(server, allow = true)
        viewModel.deleteDnsServer(server)

        val selectFailure = appString(R.string.resolver_select_not_saved)
        val fallbackFailure = appString(R.string.resolver_fallback_not_saved)
        val deleteFailure = appString(R.string.resolver_delete_not_saved)
        awaitLogsOrFailures(listOf(selectFailure, fallbackFailure, deleteFailure))
        val logs = viewModel.liveLogs.value
        assertTrue(logs.any { it.contains(selectFailure) })
        assertTrue(logs.any { it.contains(fallbackFailure) })
        assertTrue(logs.any { it.contains(deleteFailure) })
        assertEquals(emptyList<Throwable>(), waiterFailures.toList())
    }

    @Test
    fun dispatchFailuresAfterCommitKeepSavedRowsAndBecomeVisibleRecoveryLogs() = runBlocking {
        val server = server(9302)
        val committed = Collections.synchronizedSet(mutableSetOf<String>())
        viewModel.resolverCommandOperations = operations(
            setActive = {
                committed += "select"
                true
            },
            updateFallback = { _, _ ->
                committed += "fallback"
                1
            },
            deleteSafely = {
                committed += "delete"
                true
            },
            dispatch = { _, _ -> throw IllegalStateException("service dispatch failure") }
        )

        viewModel.selectDnsServer(server.id)
        awaitLogOrFailure(appString(R.string.resolver_select_saved_unsynced), 1)
        viewModel.setPlaintextFallback(server, allow = true)
        awaitLogOrFailure(appString(R.string.resolver_fallback_saved_unsynced), 2)
        viewModel.deleteDnsServer(server)
        awaitLogOrFailure(appString(R.string.resolver_delete_saved_unsynced), 3)

        val logs = viewModel.liveLogs.value
        assertTrue(logs.any { it.contains(appString(R.string.resolver_select_saved_unsynced)) })
        assertTrue(logs.any { it.contains(appString(R.string.resolver_fallback_saved_unsynced)) })
        assertTrue(logs.any { it.contains(appString(R.string.resolver_delete_saved_unsynced)) })
        assertEquals(setOf("select", "fallback", "delete"), committed.toSet())
        assertEquals(emptyList<Throwable>(), waiterFailures.toList())
    }

    @Test
    fun savedCommandsWithoutActiveResolverReportUnsyncedWithoutSuccessLogs() = runBlocking {
        val server = server(9303)
        val persisted = Collections.synchronizedSet(mutableSetOf<String>())
        val fallbackMessage = appString(R.string.resolver_transport_saved_unsynced)
        val selectMessage = appString(R.string.resolver_select_saved_unsynced)
        val deleteMessage = appString(R.string.resolver_delete_saved_unsynced)
        viewModel.resolverCommandOperations = operations(
            setActive = { persisted += "select"; true },
            updateFallback = { _, _ -> persisted += "fallback"; 1 },
            deleteSafely = { persisted += "delete"; true },
            getActive = { null },
            dispatch = { _, _ -> error("dispatch must not run without an active resolver") }
        )

        viewModel.setPlaintextFallback(server, allow = true)
        awaitLogOrFailure(fallbackMessage, 1)
        viewModel.selectDnsServer(server.id)
        awaitLogOrFailure(selectMessage, 1)
        viewModel.deleteDnsServer(server)
        awaitLogOrFailure(deleteMessage, 1)

        val logs = viewModel.liveLogs.value
        assertTrue(logs.any { it.contains(fallbackMessage) })
        assertTrue(logs.any { it.contains(selectMessage) })
        assertTrue(logs.any { it.contains(deleteMessage) })
        assertFalse(logs.any { it.contains(appString(R.string.resolver_fallback_enabled_log)) })
        assertFalse(logs.any { it.contains(appString(R.string.resolver_select_not_saved)) })
        assertFalse(logs.any { it.contains(appString(R.string.resolver_deleted_log, server.name)) })
        assertEquals(setOf("select", "fallback", "delete"), persisted.toSet())
        assertEquals(emptyList<Throwable>(), waiterFailures.toList())
    }

    @Test
    fun selectingMissingDnsShowsRecoveryGuidanceWithoutInternalId() = runBlocking {
        viewModel.resolverCommandOperations = operations(
            setActive = { false },
            updateFallback = { _, _ -> 1 },
            deleteSafely = { true },
            getActive = { null },
            dispatch = { _, _ -> error("dispatch must not run after selection failure") }
        )

        viewModel.selectDnsServer(9304)
        val missingResolverMessage = appString(R.string.resolver_missing)
        awaitLogOrFailure(missingResolverMessage, 1)

        val logs = viewModel.liveLogs.value
        assertTrue(logs.any { it.contains(missingResolverMessage) })
        assertFalse(logs.any { it.contains("9304") })
        assertEquals(emptyList<Throwable>(), waiterFailures.toList())
    }

    @Test
    fun visibleNoticeClearsOnlyAfterSuccessfulRetryOrDismissal() = runBlocking {
        viewModel.resolverCommandOperations = operations(
            setActive = { false },
            updateFallback = { _, _ -> 1 },
            deleteSafely = { true },
            dispatch = { _, _ -> }
        )
        viewModel.selectDnsServer(9305)
        val missingResolverMessage = appString(R.string.resolver_missing)
        val failed = withTimeout(10_000) {
            viewModel.uiState.first { it.resolverNotice == missingResolverMessage }
        }
        assertEquals(missingResolverMessage, failed.resolverNotice)

        viewModel.resolverCommandOperations = operations(
            setActive = { true },
            updateFallback = { _, _ -> 1 },
            deleteSafely = { true },
            dispatch = { _, _ -> }
        )
        viewModel.selectDnsServer(9305)
        withTimeout(10_000) { viewModel.uiState.first { it.resolverNotice == null } }

        viewModel.resolverCommandOperations = operations(
            setActive = { false },
            updateFallback = { _, _ -> 1 },
            deleteSafely = { true },
            dispatch = { _, _ -> }
        )
        viewModel.selectDnsServer(9305)
        withTimeout(10_000) { viewModel.uiState.first { it.resolverNotice != null } }
        viewModel.dismissResolverNotice()
        withTimeout(10_000) { viewModel.uiState.first { it.resolverNotice == null } }
        assertEquals(emptyList<Throwable>(), waiterFailures.toList())
    }

    private suspend fun awaitLogOrFailure(message: String, expectedFailures: Int) {
        withTimeout(10_000) {
            while (
                waiterFailures.size < expectedFailures &&
                viewModel.liveLogs.value.none { it.contains(message) }
            ) {
                delay(10)
            }
        }
    }
    private suspend fun awaitLogsOrFailures(expectedMessages: List<String>) {
        withTimeout(10_000) {
            while (
                waiterFailures.size < expectedMessages.size &&
                !expectedMessages.all { expected ->
                    viewModel.liveLogs.value.any { log -> log.contains(expected) }
                }
            ) {
                delay(10)
            }
        }
    }

    private fun appString(resourceId: Int, vararg formatArgs: Any): String =
        InstrumentationRegistry.getInstrumentation().targetContext.getString(resourceId, *formatArgs)

    private fun operations(
        setActive: suspend (Int) -> Boolean,
        updateFallback: suspend (Int, Boolean) -> Int,
        deleteSafely: suspend (Int) -> Boolean,
        getActive: suspend () -> DnsServer? = { server(9300) },
        dispatch: (DnsServer, Long) -> Unit
    ) = ResolverCommandOperations(
        setActiveDnsServer = setActive,
        getActiveDnsServer = getActive,
        updatePlaintextFallback = updateFallback,
        deleteDnsServerSafely = deleteSafely,
        dispatch = dispatch
    )

    private fun server(id: Int) = DnsServer(
        id = id,
        name = "Test DNS",
        primaryIp = "192.0.2.1",
        secondaryIp = null,
        allowPlaintextFallback = true
    )
}
