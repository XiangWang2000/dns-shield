package io.github.xiangwang2000.dnsshield.viewmodel

import android.content.ContentProvider
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.content.pm.ProviderInfo
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import io.github.xiangwang2000.dnsshield.blocking.LocalBlocklistParser
import io.github.xiangwang2000.dnsshield.data.LocalBlocklistDao
import io.github.xiangwang2000.dnsshield.data.LocalBlocklistDomainEntity
import io.github.xiangwang2000.dnsshield.data.LocalBlocklistEntity
import java.io.FileNotFoundException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow

internal class LocalBlocklistTestDocuments(context: Context) {
    private val provider = MemoryBlocklistProvider().apply {
        attachInfo(
            context,
            ProviderInfo().apply {
                authority = AUTHORITY
                exported = false
            }
        )
    }
    val resolver: ContentResolver = ContentResolver.wrap(provider)

    fun add(name: String, contents: String): Uri = provider.add(name, contents)

    private companion object {
        const val AUTHORITY = "io.github.xiangwang2000.dnsshield.testdocuments"
    }
}

private class MemoryBlocklistProvider : ContentProvider() {
    private data class Document(val name: String, val bytes: ByteArray)

    private val documents = mutableMapOf<String, Document>()
    private var nextId = 0

    fun add(name: String, contents: String): Uri {
        val id = synchronized(documents) {
            (++nextId).toString().also {
                documents[it] = Document(name, contents.toByteArray(Charsets.UTF_8))
            }
        }
        return Uri.parse("content://io.github.xiangwang2000.dnsshield.testdocuments/$id")
    }

    override fun onCreate(): Boolean = true

    override fun getType(uri: Uri): String = "text/plain"

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor {
        val name = document(uri).name
        return MatrixCursor(arrayOf(OpenableColumns.DISPLAY_NAME)).apply {
            addRow(arrayOf(name))
        }
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        val bytes = document(uri).bytes
        val pipe = ParcelFileDescriptor.createPipe()
        Thread({
            ParcelFileDescriptor.AutoCloseOutputStream(pipe[1]).use { it.write(bytes) }
        }, "blocklist-test-document").apply {
            isDaemon = true
            start()
        }
        return pipe[0]
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?
    ): Int = 0

    private fun document(uri: Uri): Document =
        synchronized(documents) { documents[uri.lastPathSegment] }
            ?: throw FileNotFoundException(uri.toString())
}

internal class LocalBlocklistTestDao(
    initialLists: List<LocalBlocklistEntity> = emptyList(),
    initialRemainingCapacity: Int = (LocalBlocklistParser.MAX_DOMAINS -
        initialLists.sumOf { it.domainCount }).coerceAtLeast(0)
) : LocalBlocklistDao {
    private val lock = Any()
    private val listState = MutableStateFlow(initialLists)
    private val domainsByList = mutableMapOf<Long, MutableSet<String>>()
    private var nextId = (initialLists.maxOfOrNull { it.id } ?: 0L) + 1L

    @Volatile
    var remainingCapacity: Int = initialRemainingCapacity

    private val gateClaimed = AtomicBoolean(false)
    @Volatile
    private var gateEntered: CountDownLatch? = null
    @Volatile
    private var gateRelease: CountDownLatch? = null
    @Volatile
    private var gateReturned: CountDownLatch? = null

    fun blockNextCapacityRead(): CapacityReadGate {
        val gate = CapacityReadGate()
        gateEntered = gate.entered
        gateRelease = gate.release
        gateReturned = gate.returned
        gateClaimed.set(false)
        return gate
    }

    override fun observeLists(): Flow<List<LocalBlocklistEntity>> = listState

    override suspend fun getEnabledListIds(): List<Long> =
        listState.value.filter { it.enabled }.map { it.id }

    override suspend fun getEnabledDomains(): List<String> {
        val enabledIds = getEnabledListIds().toSet()
        return synchronized(lock) {
            enabledIds.flatMap { domainsByList[it].orEmpty() }.distinct().sorted()
        }
    }

    override suspend fun countStoredDomains(): Int =
        (LocalBlocklistParser.MAX_DOMAINS - remainingCapacity).coerceAtLeast(0)

    override suspend fun remainingDomainCapacity(): Int {
        if (gateClaimed.compareAndSet(false, true)) {
            gateEntered?.countDown()
            gateRelease?.await(10, TimeUnit.SECONDS)
            gateReturned?.countDown()
        }
        return remainingCapacity
    }

    override suspend fun insertList(list: LocalBlocklistEntity): Long = synchronized(lock) {
        val id = nextId++
        listState.value = listState.value + list.copy(id = id)
        id
    }

    override suspend fun insertDomains(domains: List<LocalBlocklistDomainEntity>) {
        synchronized(lock) {
            domains.forEach { domain ->
                domainsByList.getOrPut(domain.listId) { linkedSetOf() }.add(domain.domain)
            }
            remainingCapacity = (remainingCapacity - domains.size).coerceAtLeast(0)
        }
    }

    override suspend fun setEnabled(id: Long, enabled: Boolean): Int = synchronized(lock) {
        val previous = listState.value.firstOrNull { it.id == id } ?: return@synchronized 0
        if (previous.enabled == enabled) return@synchronized 0
        listState.value = listState.value.map {
            if (it.id == id) it.copy(enabled = enabled) else it
        }
        1
    }

    override suspend fun deleteList(id: Long): Int = synchronized(lock) {
        val removed = listState.value.firstOrNull { it.id == id } ?: return@synchronized 0
        listState.value = listState.value.filterNot { it.id == id }
        val removedCount = domainsByList.remove(id)?.size ?: removed.domainCount
        remainingCapacity = (remainingCapacity + removedCount)
            .coerceAtMost(LocalBlocklistParser.MAX_DOMAINS)
        1
    }
}

internal class CapacityReadGate {
    val entered = CountDownLatch(1)
    val release = CountDownLatch(1)
    val returned = CountDownLatch(1)
}