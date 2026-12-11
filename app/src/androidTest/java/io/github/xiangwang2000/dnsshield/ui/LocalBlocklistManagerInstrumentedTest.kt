package io.github.xiangwang2000.dnsshield.ui

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.core.app.ActivityOptionsCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import io.github.xiangwang2000.dnsshield.MainActivity
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.LocalBlocklistEntity
import io.github.xiangwang2000.dnsshield.ui.theme.MyApplicationTheme
import io.github.xiangwang2000.dnsshield.viewmodel.LocalBlocklistController
import io.github.xiangwang2000.dnsshield.viewmodel.LocalBlocklistTestDao
import io.github.xiangwang2000.dnsshield.viewmodel.LocalBlocklistTestDocuments
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = Build.VERSION_CODES.Q)
class LocalBlocklistManagerInstrumentedTest {
    @get:Rule
    val compose = createEmptyComposeRule()

    private var activity: MainActivity? = null
    private var scope: CoroutineScope? = null

    @After
    fun tearDown() {
        scope?.cancel()
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        activity?.let { current -> instrumentation.runOnMainSync { current.finish() } }
    }

    @Test
    fun dialogImportsTogglesAndRemovesList() = runBlocking {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val documents = LocalBlocklistTestDocuments(instrumentation.targetContext)
        val documentUri = documents.add("imported.txt", "ads.example\ntracker.example\n")
        val original = LocalBlocklistEntity(id = 41, name = "Existing list", enabled = true, domainCount = 1)
        val dao = LocalBlocklistTestDao(initialLists = listOf(original))
        val operationScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        scope = operationScope
        val controller = LocalBlocklistController(
            documents.resolver,
            dao,
            operationScope
        ) { "Imported blocklist" }
        val registry = ImportDocumentRegistry(documentUri)
        val current = instrumentation.startActivitySync(
            Intent(instrumentation.targetContext, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
        ) as MainActivity
        activity = current

        instrumentation.runOnMainSync {
            current.setContent {
                CompositionLocalProvider(LocalActivityResultRegistryOwner provides registry) {
                    MyApplicationTheme {
                        LocalBlocklistManager(controller, onClose = {})
                    }
                }
            }
        }

        compose.onNodeWithTag("local_blocklist_import").assertIsDisplayed().performClick()
        withTimeout(5_000) {
            controller.state.first { it.preview?.name == "imported.txt" }
        }
        compose.onNodeWithTag("local_blocklist_preview_name").assertTextEquals("imported.txt")
        compose.onNodeWithTag("local_blocklist_apply").assertIsEnabled().performClick()

        withTimeout(5_000) {
            controller.state.first {
                !it.busy && it.message == R.string.local_blocklist_imported
            }
        }
        compose.onNodeWithTag("local_blocklist_status")
            .assertTextEquals(instrumentation.targetContext.getString(R.string.local_blocklist_imported))
        compose.waitUntil(5_000) { controller.lists.value.size == 2 }

        val imported = controller.lists.value.single { it.name == "imported.txt" }
        val toggleTag = "local_blocklist_toggle_" + imported.id
        compose.onNodeWithTag(toggleTag).assertIsDisplayed().performClick()
        compose.waitUntil(5_000) {
            controller.lists.value.firstOrNull { it.id == imported.id }?.enabled == false
        }
        assertFalse(controller.lists.value.single { it.id == imported.id }.enabled)

        val removeTag = "local_blocklist_remove_" + imported.id
        compose.onNodeWithTag(removeTag).assertIsDisplayed().performClick()
        compose.onNodeWithTag("local_blocklist_remove_confirm").assertIsEnabled().performClick()
        compose.waitUntil(5_000) { controller.lists.value.size == 1 }
        assertEquals(listOf(original), controller.lists.value)
        compose.waitUntil(5_000) { controller.state.value.message == R.string.local_blocklist_removed }
        assertTrue(controller.state.value.message == R.string.local_blocklist_removed)
    }

    private class ImportDocumentRegistry(
        private val documentUri: Uri
    ) : ActivityResultRegistry(), ActivityResultRegistryOwner {
        override val activityResultRegistry: ActivityResultRegistry
            get() = this

        override fun <I, O> onLaunch(
            requestCode: Int,
            contract: ActivityResultContract<I, O>,
            input: I,
            options: ActivityOptionsCompat?
        ) {
            check(contract is ActivityResultContracts.GetContent)
            dispatchResult(requestCode, Activity.RESULT_OK, Intent().setData(documentUri))
        }
    }
}