package io.github.xiangwang2000.dnsshield.viewmodel

import android.content.Context
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import io.github.xiangwang2000.dnsshield.R
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = Build.VERSION_CODES.Q)
class LocalBlocklistControllerInstrumentedTest {
    private lateinit var documents: LocalBlocklistTestDocuments
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
        documents = LocalBlocklistTestDocuments(context)
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    }

    @After
    fun tearDown() {
        scope.cancel()
    }

    @Test
    fun previewParsesAndApplyStoresDocument() = runBlocking {
        val dao = LocalBlocklistTestDao()
        val controller = controller(dao)
        controller.previewFrom(
            documents.add(
                "rules.txt",
                "0.0.0.0 Ads.Example.com ads.example.com\nlocalhost\ninvalid..domain\n"
            )
        )

        val preview = awaitState(controller) { it.preview != null }.preview
        assertNotNull(preview)
        assertEquals("rules.txt", preview!!.name)
        assertEquals(setOf("ads.example.com"), preview.contents.domains)
        assertEquals(1, preview.contents.duplicates)
        assertEquals(2, preview.contents.skipped)
        assertEquals(50_000, preview.remainingDomains)

        controller.applyPreview()
        val applied = awaitState(controller) {
            !it.busy && it.message == R.string.local_blocklist_imported
        }
        assertFalse(applied.isError)
        assertEquals(listOf("ads.example.com"), dao.getEnabledDomains())
        assertEquals("rules.txt", dao.observeLists().first().single().name)
    }

    @Test
    fun cancelledPreviewCannotOverwriteNewerGeneration() = runBlocking {
        val dao = LocalBlocklistTestDao()
        val gate = dao.blockNextCapacityRead()
        val controller = controller(dao)
        controller.previewFrom(documents.add("older.txt", "older.example\n"))
        assertTrue("The first preview did not reach the held capacity read.", gate.entered.await(5, TimeUnit.SECONDS))

        controller.cancelPreview()
        assertFalse(controller.state.value.busy)
        assertNull(controller.state.value.preview)

        controller.previewFrom(documents.add("newer.txt", "newer.example\n"))
        val newer = awaitState(controller) { it.preview?.name == "newer.txt" }.preview
        assertNotNull(newer)

        gate.release.countDown()
        assertTrue("The older capacity read did not resume.", gate.returned.await(5, TimeUnit.SECONDS))
        val stalePreview = withTimeoutOrNull(300) {
            controller.state.first { it.preview?.name == "older.txt" }
        }
        assertNull("A cancelled generation replaced the newer preview.", stalePreview)
        assertEquals("newer.txt", controller.state.value.preview?.name)
    }

    @Test
    fun applyPreviewReportsCapacityChangedSincePreview() = runBlocking {
        val dao = LocalBlocklistTestDao(initialRemainingCapacity = 1)
        val controller = controller(dao)
        controller.previewFrom(documents.add("last-slot.txt", "last.example\n"))

        val preview = awaitState(controller) { it.preview != null }.preview
        assertEquals(1, preview?.remainingDomains)
        dao.remainingCapacity = 0

        controller.applyPreview()
        val changed = awaitState(controller) {
            !it.busy && it.message == R.string.local_blocklist_capacity_changed
        }
        assertTrue(changed.isError)
        assertEquals(0, changed.preview?.remainingDomains)
        assertTrue(requireNotNull(changed.preview).exceedsCapacity)
        assertTrue(dao.observeLists().first().isEmpty())
    }

    private fun controller(dao: LocalBlocklistTestDao) = LocalBlocklistController(
        documents.resolver,
        dao,
        scope
    ) { "Imported blocklist" }

    private suspend fun awaitState(
        controller: LocalBlocklistController,
        predicate: (LocalBlocklistUiState) -> Boolean
    ): LocalBlocklistUiState = withTimeout(5_000) {
        controller.state.first(predicate)
    }
}