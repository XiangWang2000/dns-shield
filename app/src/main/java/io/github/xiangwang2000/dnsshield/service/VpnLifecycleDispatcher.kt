package io.github.xiangwang2000.dnsshield.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.logError
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.ACTION_RELOAD_DOMAIN_POLICY
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.ACTION_RESTART
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.ACTION_START
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.ACTION_STOP
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.ACTION_UPDATE_DNS
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.EXTRA_RESOLVER_COMMAND_REVISION
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.TAG
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.addLog
import io.github.xiangwang2000.dnsshield.service.DnsVpnService.Companion.lifecycleStateFlow
import kotlinx.coroutines.*

/** Serializes Android start commands, durable user intent and deferred stopSelf calls. */
internal class VpnLifecycleDispatcher(
    private val service: VpnService,
    private val serviceScope: CoroutineScope,
    private val prepareVpnStart: (Int, String) -> Boolean
) {
    private val lifecycleCommands = lifecycleMailbox()
    val lifecycleRequests = VpnLifecycleRequestTracker()
    private val lifecycleCommandTracker = VpnLifecycleCommandTracker()
    private val lifecycleDispatchLock = Any()
    private val userIntentStore by lazy {
        VpnUserIntentStore(
            service.getSharedPreferences(VPN_SERVICE_PREFERENCES, Context.MODE_PRIVATE)
        )
    }
    @Volatile
    private var latestLifecycleStartId = 0

    private fun logUserIntentPersistenceFailure(
        action: String,
        consequence: String,
        exception: Exception? = null
    ) {
        val message = "Failed to persist explicit VPN $action intent; $consequence"
        logError(TAG, message, exception)
        addLog(service.getString(R.string.vpn_intent_write_failed))
    }

    fun enqueue(command: LifecycleCommand) {
        synchronized(lifecycleDispatchLock) {
            lifecycleCommandTracker.commandEnqueued()
            val result = lifecycleCommands.offer(command)
            if (!result.accepted) logError(TAG, "VPN lifecycle mailbox is closed")
            val retired = if (result.accepted) result.discarded.size else 1
            repeat(retired) {
                lifecycleCommandTracker.commandCompleted()?.let { startId ->
                    serviceScope.launch(Dispatchers.Main.immediate) { stopSelfIfIdle(startId) }
                }
            }
        }
    }

    private fun completeLifecycleCommand() {
        lifecycleCommandTracker.commandCompleted()?.let(::stopSelfIfIdle)
    }

    fun start(handle: suspend (LifecycleCommand) -> Unit) {
        serviceScope.launch(Dispatchers.Main.immediate) {
            while (isActive) {
                val command = lifecycleCommands.receive() ?: break
                try {
                    handle(command)
                } finally {
                    completeLifecycleCommand()
                }
            }
        }
    }

    fun close() {
        lifecycleRequests.nextRequest()
        lifecycleCommands.close()
    }

    fun onStartCommand(intent: Intent?, startId: Int): Int {
        latestLifecycleStartId = startId
        when (intent?.action) {
            ACTION_START -> {
                synchronized(lifecycleDispatchLock) {
                    val requestGeneration = lifecycleRequests.nextRequest()
                    if (!prepareVpnStart(startId, "explicit start")) return Service.START_NOT_STICKY
                    val intentWrite = userIntentStore.stageExplicitStart()
                    addLog(service.getString(R.string.vpn_command_start))
                    enqueue(
                        LifecycleCommand.Start(startId, requestGeneration, intentWrite)
                    )
                }
            }
            ACTION_STOP -> {
                synchronized(lifecycleDispatchLock) {
                    lifecycleRequests.nextRequest()
                    val intentWrite = userIntentStore.stageExplicitStop()
                    addLog(service.getString(R.string.vpn_command_stop))
                    service.stopService(Intent(service, VpnRecoveryService::class.java))
                    enqueue(LifecycleCommand.Stop(startId, intentWrite))
                }
            }
            ACTION_RESTART -> {
                synchronized(lifecycleDispatchLock) {
                    addLog(service.getString(R.string.vpn_command_restart))
                    val requestGeneration = lifecycleRequests.nextRequest()
                    if (userIntentStore.snapshot().shouldRecoverFromSystemStart(systemAlwaysOnEnabled())) {
                        if (!prepareVpnStart(startId, "restart")) return Service.START_NOT_STICKY
                        enqueue(LifecycleCommand.Restart(startId, requestGeneration))
                    } else {
                        finishIgnoredSystemStart(startId)
                    }
                }
            }
            ACTION_UPDATE_DNS -> {
                val resolverId = intent.getIntExtra("resolverId", -1)
                val requestedRevision = if (intent.hasExtra(EXTRA_RESOLVER_COMMAND_REVISION)) {
                    intent.getLongExtra(EXTRA_RESOLVER_COMMAND_REVISION, 0L)
                } else {
                    null
                }
                val submission = ResolverCommandRuntime.coordinator.submitReceived(requestedRevision) { }
                enqueue(
                    LifecycleCommand.UpdateDns(
                        startId,
                        ResolverUpdateCommand(resolverId, submission.revision),
                        submission.result
                    )
                )
            }
            ACTION_RELOAD_DOMAIN_POLICY -> {
                enqueue(LifecycleCommand.ReloadDomainPolicy(startId))
            }
            null, VpnService.SERVICE_INTERFACE -> {
                synchronized(lifecycleDispatchLock) {
                    val userIntent = userIntentStore.snapshot()
                    if (userIntent.shouldRecoverFromSystemStart(systemAlwaysOnEnabled())) {
                        addLog(service.getString(R.string.vpn_command_recover))
                        val requestGeneration = lifecycleRequests.nextRequest()
                        if (!prepareVpnStart(startId, "system recovery")) return Service.START_NOT_STICKY
                        enqueue(LifecycleCommand.Start(startId, requestGeneration))
                    } else {
                        finishIgnoredSystemStart(startId)
                    }
                }
            }
        }
        return if (userIntentStore.snapshot().shouldUseStickyServiceStart(systemAlwaysOnEnabled())) {
            Service.START_STICKY
        } else {
            Service.START_NOT_STICKY
        }
    }

    private fun finishIgnoredSystemStart(startId: Int) {
        if (!prepareVpnStart(startId, "ignored system start")) return
        service.stopForeground(Service.STOP_FOREGROUND_REMOVE)
        stopSelfIfIdle(startId)
    }

    fun onRevoke() {
        addLog(service.getString(R.string.vpn_command_revoked))
        synchronized(lifecycleDispatchLock) {
            lifecycleRequests.nextRequest()
            val intentWrite = userIntentStore.stageAuthorizationRevoke()
            service.stopService(Intent(service, VpnRecoveryService::class.java))
            // The superclass stops unconditionally; the queued STOP persists intent and uses startId-aware cleanup.
            enqueue(
                LifecycleCommand.Stop(
                    latestLifecycleStartId,
                    intentWrite,
                    revoked = true
                )
            )
        }
    }

    fun isCurrentStartRequest(requestGeneration: Long): Boolean =
        userIntentStore.snapshot().shouldAcceptStartRequest(
            isCurrentRequest = lifecycleRequests.isCurrent(requestGeneration),
            systemAlwaysOn = systemAlwaysOnEnabled()
        )

    suspend fun persistExplicitStart(write: VpnUserIntentWrite): Boolean {
        if (persistUserIntent(write, "start", "VPN startup is cancelled")) return true

        userIntentStore.stageFailedStartFallback(write)?.let { fallback ->
            persistUserIntent(
                fallback,
                "failed-start fallback",
                "in-process recovery is blocked, but a fresh process may read the previous persisted intent"
            )
        }
        return false
    }

    suspend fun persistUserIntent(
        write: VpnUserIntentWrite,
        action: String,
        consequence: String
    ): Boolean {
        val persisted = try {
            userIntentStore.persist(write)
        } catch (exception: CancellationException) {
            throw exception
        } catch (exception: Exception) {
            logUserIntentPersistenceFailure(action, consequence, exception)
            return false
        }
        if (!persisted) logUserIntentPersistenceFailure(action, consequence)
        return persisted
    }

    fun stopSelfIfIdle(startId: Int) {
        synchronized(lifecycleDispatchLock) {
            val eligibleStartId = lifecycleCommandTracker.requestIdleStop(
                startId,
                lifecycleStateFlow.value
            ) ?: return
            service.stopService(Intent(service, VpnRecoveryService::class.java))
            service.stopSelfResult(eligibleStartId)
        }
    }

    private fun systemAlwaysOnEnabled(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && service.isAlwaysOn
}
