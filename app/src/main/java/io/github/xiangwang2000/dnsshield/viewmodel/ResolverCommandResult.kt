package io.github.xiangwang2000.dnsshield.viewmodel

import io.github.xiangwang2000.dnsshield.data.DnsServer
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Deferred
import java.util.concurrent.atomic.AtomicBoolean

internal sealed interface ResolverCommandResult<out T> {
    data class Completed<T>(val value: T) : ResolverCommandResult<T>
    data class Failed(val cause: Exception, val persisted: Boolean) : ResolverCommandResult<Nothing>
}

internal enum class ResolverCommandApplyStatus {
    NOT_SAVED,
    SAVED_UNSYNCED,
    APPLIED
}

internal data class ResolverCommandOperations(
    val setActiveDnsServer: suspend (Int) -> Boolean,
    val getActiveDnsServer: suspend () -> DnsServer?,
    val updatePlaintextFallback: suspend (Int, Boolean) -> Int,
    val deleteDnsServerSafely: suspend (Int) -> Boolean,
    val dispatch: (DnsServer, Long) -> Unit
)

internal suspend fun <T> awaitResolverCommandResult(
    result: Deferred<T>,
    persisted: AtomicBoolean
): ResolverCommandResult<T> {
    return try {
        ResolverCommandResult.Completed(result.await())
    } catch (cancellation: CancellationException) {
        throw cancellation
    } catch (exception: Exception) {
        ResolverCommandResult.Failed(exception, persisted.get())
    }
}

internal suspend fun persistFallbackPolicy(
    allow: Boolean,
    applyRuntimePolicy: (Boolean) -> Boolean,
    onPersisted: () -> Unit,
    persist: suspend () -> Boolean,
    dispatch: suspend () -> Boolean
): ResolverCommandApplyStatus {
    val strictFenceApplied = allow || applyRuntimePolicy(false)

    if (!persist()) return ResolverCommandApplyStatus.NOT_SAVED
    onPersisted()

    if (!dispatch()) return ResolverCommandApplyStatus.SAVED_UNSYNCED
    if (allow && !applyRuntimePolicy(true)) return ResolverCommandApplyStatus.SAVED_UNSYNCED

    return if (strictFenceApplied) {
        ResolverCommandApplyStatus.APPLIED
    } else {
        ResolverCommandApplyStatus.SAVED_UNSYNCED
    }
}
