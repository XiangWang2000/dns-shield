package io.github.xiangwang2000.dnsshield.service

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class VpnLifecycleMailboxTest {
    private enum class Key { START, STOP, FAILURE, TUNNEL }

    private data class Command(val key: Key, val value: Int)

    @Test
    fun regularOffersPreserveEveryCommandInFifoOrder() = runBlocking {
        val mailbox = mailbox(capacity = 4)
        val commands = listOf(
            Command(Key.START, 1),
            Command(Key.STOP, 2),
            Command(Key.START, 3)
        )

        commands.forEach { assertEquals(VpnLifecycleMailbox.OfferState.Enqueued, mailbox.offer(it).state) }
        assertEquals(commands.size, mailbox.pendingCount())
        commands.forEach { assertEquals(it, mailbox.receive()) }
        mailbox.close()
        assertEquals(null, mailbox.receive())
    }

    @Test
    fun saturationCompactsToTheLatestCommandForEachKeyAndReportsDiscardedWork() = runBlocking {
        val mailbox = mailbox(capacity = 4)
        val firstStart = Command(Key.START, 1)
        val stop = Command(Key.STOP, 2)
        val latestStart = Command(Key.START, 3)

        mailbox.offer(firstStart)
        mailbox.offer(stop)
        mailbox.offer(latestStart)
        val failure = Command(Key.FAILURE, 4)
        mailbox.offer(failure)
        val tunnel = Command(Key.TUNNEL, 5)
        val result = mailbox.offer(tunnel)

        assertEquals(VpnLifecycleMailbox.OfferState.Compacted, result.state)
        assertEquals(listOf(firstStart), result.discarded)
        assertEquals(listOf(stop, latestStart, failure, tunnel), buildList {
            repeat(4) { add(mailbox.receive()!!) }
        })
        mailbox.close()
    }

    @Test
    fun saturationMergeCanKeepDominantGenerationWhileAdvancingItsQueuePosition() = runBlocking {
        val mailbox = mailbox(capacity = 4)
        val currentTunnelEnded = Command(Key.TUNNEL, 7)
        val stop = Command(Key.STOP, 8)
        val staleTunnelEnded = Command(Key.TUNNEL, 6)

        mailbox.offer(currentTunnelEnded)
        mailbox.offer(stop)
        mailbox.offer(Command(Key.START, 9))
        mailbox.offer(Command(Key.FAILURE, 10))
        val result = mailbox.offer(staleTunnelEnded)

        assertEquals(VpnLifecycleMailbox.OfferState.Compacted, result.state)
        assertEquals(listOf(currentTunnelEnded), result.discarded)
        assertEquals(Command(Key.STOP, 8), mailbox.receive())
        assertEquals(Command(Key.START, 9), mailbox.receive())
        assertEquals(Command(Key.FAILURE, 10), mailbox.receive())
        assertEquals(currentTunnelEnded, mailbox.receive())
        mailbox.close()
    }

    @Test
    fun closeRejectsNewWorkAndDrainsAlreadyAcceptedItems() = runBlocking {
        val mailbox = mailbox(capacity = 4)
        val accepted = Command(Key.START, 1)
        mailbox.offer(accepted)
        mailbox.close()

        val result = mailbox.offer(Command(Key.STOP, 2))
        assertEquals(VpnLifecycleMailbox.OfferState.Closed, result.state)
        assertFalse(result.accepted)
        assertEquals(accepted, mailbox.receive())
        assertEquals(null, mailbox.receive())
    }

    @Test
    fun lifecycleMailboxPreservesLatestDnsBarrierAndStopRestartDuringSaturation() = runBlocking {
        val mailbox = lifecycleMailbox(capacity = 9)
        val latestDnsBarrier = CompletableDeferred<Unit>()
        val olderDnsBarrier = CompletableDeferred<Unit>()
        val oldStop = LifecycleCommand.Stop(
            startId = 2,
            intentWrite = intentWrite(1, VpnUserIntentWriteKind.EXPLICIT_STOP)
        )
        val oldRestart = LifecycleCommand.Restart(startId = 3, requestGeneration = 3)
        val highRevisionDns = LifecycleCommand.UpdateDns(
            startId = 4,
            command = ResolverUpdateCommand(requestedResolverId = 120, revision = 12),
            queueBarrier = latestDnsBarrier
        )
        val lowRevisionDns = LifecycleCommand.UpdateDns(
            startId = 5,
            command = ResolverUpdateCommand(requestedResolverId = 100, revision = 10),
            queueBarrier = olderDnsBarrier
        )
        val latestStop = LifecycleCommand.Stop(
            startId = 8,
            intentWrite = intentWrite(2, VpnUserIntentWriteKind.EXPLICIT_STOP)
        )
        val queued = listOf(
            LifecycleCommand.Start(startId = 1, requestGeneration = 1),
            oldStop,
            oldRestart,
            highRevisionDns,
            LifecycleCommand.NetworkAddressConflict(callbackToken = 5, networkId = 50),
            LifecycleCommand.Start(
                startId = 6,
                requestGeneration = 6,
                intentWrite = intentWrite(3, VpnUserIntentWriteKind.EXPLICIT_START)
            ),
            LifecycleCommand.Stop(
                startId = 7,
                intentWrite = intentWrite(4, VpnUserIntentWriteKind.AUTHORIZATION_REVOKE),
                revoked = true
            ),
            lowRevisionDns,
            latestStop
        )

        queued.forEach { assertEquals(VpnLifecycleMailbox.OfferState.Enqueued, mailbox.offer(it).state) }
        val latestRestart = LifecycleCommand.Restart(startId = 9, requestGeneration = 9)
        val result = mailbox.offer(latestRestart)

        assertEquals(VpnLifecycleMailbox.OfferState.Compacted, result.state)
        assertEquals(listOf(oldStop, oldRestart, highRevisionDns), result.discarded)
        val retained = buildList {
            repeat(mailbox.pendingCount()) { add(mailbox.receive()!!) }
        }
        assertTrue(retained.contains(latestStop))
        assertTrue(retained.contains(latestRestart))
        assertTrue(retained.any { it is LifecycleCommand.Start && it.intentWrite == null })
        assertTrue(retained.any { it is LifecycleCommand.Start && it.intentWrite != null })
        assertTrue(retained.any { it is LifecycleCommand.Stop && it.revoked })

        val retainedDns = retained.filterIsInstance<LifecycleCommand.UpdateDns>().single()
        assertEquals(12L, retainedDns.command.revision)
        assertEquals(5, retainedDns.startId)
        assertSame(latestDnsBarrier, retainedDns.queueBarrier)
    }

    private fun intentWrite(revision: Long, kind: VpnUserIntentWriteKind) = VpnUserIntentWrite(
        revision = revision,
        state = VpnUserIntentState(desiredEnabled = kind == VpnUserIntentWriteKind.EXPLICIT_START),
        kind = kind,
        durableCompletion = CompletableDeferred()
    )

    private fun mailbox(capacity: Int) = VpnLifecycleMailbox(
        capacity = capacity,
        keys = Key.entries.toSet(),
        keyOf = Command::key,
        mergeOnSaturation = mapOf(Key.TUNNEL to { current: Command, incoming: Command ->
            if (incoming.value > current.value) incoming else current
        })
    )
}
