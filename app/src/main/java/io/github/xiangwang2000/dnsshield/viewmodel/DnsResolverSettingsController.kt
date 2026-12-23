package io.github.xiangwang2000.dnsshield.viewmodel

import android.app.Application
import android.content.Intent
import android.os.Build
import androidx.room.withTransaction
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.AppDatabase
import io.github.xiangwang2000.dnsshield.data.DnsDao
import io.github.xiangwang2000.dnsshield.data.DnsResolverIndex
import io.github.xiangwang2000.dnsshield.data.DnsResolverMode
import io.github.xiangwang2000.dnsshield.data.DnsServer
import io.github.xiangwang2000.dnsshield.service.DohEndpointConfiguration
import io.github.xiangwang2000.dnsshield.service.DnsVpnService
import io.github.xiangwang2000.dnsshield.service.IpAddressLiteral
import io.github.xiangwang2000.dnsshield.service.ResolverCommandRuntime
import io.github.xiangwang2000.dnsshield.logError
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal class CustomDnsServerInput(
    val name: String,
    val primaryIp: String,
    val secondaryIp: String?,
    val allowPlaintextFallback: Boolean,
    val primaryDohUrl: String?,
    val primaryDohBootstrapIps: String?,
    val secondaryDohUrl: String?,
    val secondaryDohBootstrapIps: String?
)

internal class DnsResolverSettingsController(
    private val application: Application,
    private val db: AppDatabase,
    private val dnsDao: DnsDao,
    scope: CoroutineScope,
    private val addLog: (String) -> Unit
) {
    private val resolverCommandCoordinator = ResolverCommandRuntime.coordinator
    private val _resolverNotice = MutableStateFlow<String?>(null)
    val resolverNotice = _resolverNotice.asStateFlow()
    private val resolverNoticeLock = Any()
    private var latestResolverNoticeCommand = 0L

    internal var resolverCommandOperations = ResolverCommandOperations(
        setActiveDnsServer = dnsDao::setActiveDnsServer,
        getActiveDnsServer = dnsDao::getActiveDnsServer,
        updatePlaintextFallback = dnsDao::updatePlaintextFallback,
        deleteDnsServerSafely = dnsDao::deleteDnsServerSafely,
        dispatch = ::sendResolverUpdate
    )
    internal var resolverCommandWaiterScope: CoroutineScope = scope

    private fun beginResolverCommandNotice(): Long = synchronized(resolverNoticeLock) {
        ++latestResolverNoticeCommand
    }

    private fun publishResolverNotice(commandId: Long, message: String?) {
        synchronized(resolverNoticeLock) {
            if (commandId == latestResolverNoticeCommand) {
                _resolverNotice.value = message
            }
        }
    }

    fun dismissResolverNotice() {
        synchronized(resolverNoticeLock) {
            ++latestResolverNoticeCommand
            _resolverNotice.value = null
        }
    }

    private fun showResolverCommandMessage(
        message: String,
        commandId: Long
    ) {
        addLog(message)
        publishResolverNotice(commandId, message)
    }

    private fun reportResolverCommandFailure(
        operation: String,
        exception: Exception,
        message: String,
        commandId: Long
    ) {
        logError("DnsVpnViewModel", operation, exception)
        showResolverCommandMessage(message, commandId)
    }

    // DNS Servers list
    val dnsServers = dnsDao.getDnsServersFlow().stateIn(
        scope = scope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    // Current active DNS server configuration in DB
    val activeDnsServer = dnsDao.getActiveDnsServerFlow().stateIn(
        scope = scope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = null
    )

    fun selectDnsServer(serverId: Int) {
        val resolverNoticeCommand = beginResolverCommandNotice()
        val persisted = AtomicBoolean(false)
        val unsupportedSystemResolver = AtomicBoolean(false)
        val operations = resolverCommandOperations
        val submission = resolverCommandCoordinator.submit { revision ->
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q &&
                dnsDao.getDnsServerById(serverId)?.resolverMode == DnsResolverMode.SYSTEM
            ) {
                unsupportedSystemResolver.set(true)
                ResolverCommandApplyStatus.NOT_SAVED
            } else if (!operations.setActiveDnsServer(serverId)) {
                ResolverCommandApplyStatus.NOT_SAVED
            } else {
                persisted.set(true)
                val activeServer = operations.getActiveDnsServer()
                if (resolverCommandCoordinator.dispatchIfCurrent(revision, activeServer, operations.dispatch)) {
                    ResolverCommandApplyStatus.APPLIED
                } else {
                    ResolverCommandApplyStatus.SAVED_UNSYNCED
                }
            }
        }
        resolverCommandWaiterScope.launch(Dispatchers.IO) {
            when (val result = awaitResolverCommandResult(submission.result, persisted)) {
                is ResolverCommandResult.Completed -> {
                    when (result.value) {
                        ResolverCommandApplyStatus.NOT_SAVED ->
                            showResolverCommandMessage(
                                if (unsupportedSystemResolver.get()) application.getString(R.string.resolver_system_android_required)
                                else application.getString(R.string.resolver_missing),
                                resolverNoticeCommand
                            )
                        ResolverCommandApplyStatus.SAVED_UNSYNCED -> {
                            addLog(application.getString(R.string.resolver_select_saved_unsynced))
                            publishResolverNotice(
                                resolverNoticeCommand,
                                application.getString(R.string.resolver_select_saved_unsynced)
                            )
                        }
                        ResolverCommandApplyStatus.APPLIED -> publishResolverNotice(resolverNoticeCommand, null)
                    }
                }
                is ResolverCommandResult.Failed -> {
                    reportResolverCommandFailure(
                        "DNS selection command failed",
                        result.cause,
                        if (result.persisted) {
                            application.getString(R.string.resolver_select_saved_unsynced)
                        } else {
                            application.getString(R.string.resolver_select_not_saved)
                        },
                        resolverNoticeCommand
                    )
                }
            }
        }
    }
    private fun sendResolverUpdate(server: DnsServer, revision: Long) {
        val intent = Intent(application, DnsVpnService::class.java).apply {
            action = DnsVpnService.ACTION_UPDATE_DNS
            putExtra("resolverId", server.id)
            putExtra(DnsVpnService.EXTRA_RESOLVER_COMMAND_REVISION, revision)
        }
        application.startService(intent)
    }

    fun setPlaintextFallback(server: DnsServer, allow: Boolean) {
        if (server.resolverMode == DnsResolverMode.SYSTEM) return

        val resolverNoticeCommand = beginResolverCommandNotice()
        if (!allow && !DohEndpointConfiguration.hasUsableEncryptedEndpoint(server)) {
            val message = application.getString(R.string.resolver_requires_encrypted_endpoint)
            addLog(application.getString(R.string.resolver_strict_failed_log, message))
            publishResolverNotice(resolverNoticeCommand, message)
            return
        }

        val persisted = AtomicBoolean(false)
        val operations = resolverCommandOperations
        val submission = resolverCommandCoordinator.submitFallbackPolicy(
            server.id,
            onSubmitted = { revision ->
                DnsVpnService.requestPlaintextFallbackAllowed(server.id, revision, allow)
            }
        ) { revision, applyRuntimeFence ->
            persistFallbackPolicy(
                allow = allow,
                applyRuntimePolicy = { allowed ->
                    var policyApplied = false
                    val current = applyRuntimeFence {
                        policyApplied = if (allowed) {
                            DnsVpnService.applyStoredPlaintextFallbackPolicy(
                                server.id,
                                revision,
                                allowed
                            )
                        } else {
                            DnsVpnService.requestPlaintextFallbackAllowed(
                                server.id,
                                revision,
                                allowed
                            )
                        }
                    }
                    current && policyApplied
                },
                onPersisted = {
                    persisted.set(true)
                    DnsVpnService.markPlaintextFallbackPolicyPersisted(
                        server.id,
                        revision,
                        allow
                    )
                },
                persist = { operations.updatePlaintextFallback(server.id, allow) > 0 },
                dispatch = {
                    val activeServer = operations.getActiveDnsServer()
                    resolverCommandCoordinator.dispatchIfCurrent(revision, activeServer, operations.dispatch)
                }
            )
        }
        resolverCommandWaiterScope.launch(Dispatchers.IO) {
            when (val result = awaitResolverCommandResult(submission.result, persisted)) {
                is ResolverCommandResult.Completed -> {
                    when (result.value) {
                        ResolverCommandApplyStatus.APPLIED -> {
                            publishResolverNotice(resolverNoticeCommand, null)
                            addLog(
                                if (allow) application.getString(R.string.resolver_fallback_enabled_log)
                                else application.getString(R.string.resolver_fallback_disabled_log)
                            )
                        }
                        ResolverCommandApplyStatus.NOT_SAVED ->
                            showResolverCommandMessage(
                                if (allow) application.getString(R.string.resolver_fallback_not_saved)
                                else application.getString(R.string.resolver_strict_not_saved),
                                resolverNoticeCommand
                            )
                        ResolverCommandApplyStatus.SAVED_UNSYNCED -> {
                            addLog(application.getString(R.string.resolver_transport_saved_unsynced))
                            publishResolverNotice(
                                resolverNoticeCommand,
                                application.getString(R.string.resolver_transport_saved_unsynced)
                            )
                        }
                    }
                }
                is ResolverCommandResult.Failed -> {
                    reportResolverCommandFailure(
                        "DNS fallback policy command failed",
                        result.cause,
                        if (result.persisted) {
                            if (allow) application.getString(R.string.resolver_fallback_saved_unsynced)
                            else application.getString(R.string.resolver_strict_saved_unsynced)
                        } else {
                            if (allow) application.getString(R.string.resolver_fallback_not_saved)
                            else application.getString(R.string.resolver_strict_not_saved)
                        },
                        resolverNoticeCommand
                    )
                }
            }
        }
    }

    suspend fun addCustomDnsServer(input: CustomDnsServerInput): String? {
        return withContext(Dispatchers.IO) {
            val allowPlaintextFallback = input.allowPlaintextFallback
            val trimmedName = input.name.trim()
            val enteredPrimary = input.primaryIp.trim()
            val enteredSecondary = input.secondaryIp?.trim()?.takeIf(String::isNotEmpty)
            val trimmedPrimary = IpAddressLiteral.parse(enteredPrimary)?.normalized
            val trimmedSec = enteredSecondary?.let { IpAddressLiteral.parse(it)?.normalized }
            val trimmedPrimaryDohUrl = input.primaryDohUrl?.trim()?.takeIf(String::isNotEmpty)
            val trimmedPrimaryBootstrap = input.primaryDohBootstrapIps?.trim().orEmpty()
            val trimmedSecondaryDohUrl = input.secondaryDohUrl?.trim()?.takeIf(String::isNotEmpty)
            val trimmedSecondaryBootstrap = input.secondaryDohBootstrapIps?.trim().orEmpty()

            if (trimmedName.isEmpty()) {
                return@withContext application.getString(R.string.resolver_name_required)
            }
            if (trimmedPrimary == null) {
                return@withContext application.getString(R.string.resolver_primary_ip_invalid)
            }
            if (enteredSecondary != null && trimmedSec == null) {
                return@withContext application.getString(R.string.resolver_secondary_ip_invalid)
            }

            val dohError = sequenceOf(
                DohEndpointConfiguration.validationError(
                    trimmedPrimaryDohUrl.orEmpty(),
                    trimmedPrimaryBootstrap,
                    strict = !allowPlaintextFallback
                ),
                DohEndpointConfiguration.validationError(
                    trimmedSecondaryDohUrl.orEmpty(),
                    trimmedSecondaryBootstrap,
                    strict = !allowPlaintextFallback
                )
            ).filterNotNull().firstOrNull()
            if (dohError != null) {
                return@withContext application.getString(dohError)
            }
            if (!allowPlaintextFallback && !DohEndpointConfiguration.hasUsableEncryptedEndpoint(
                    trimmedPrimary,
                    trimmedSec,
                    trimmedPrimaryDohUrl,
                    trimmedPrimaryBootstrap,
                    trimmedSecondaryDohUrl,
                    trimmedSecondaryBootstrap
                )
            ) {
                return@withContext application.getString(R.string.resolver_requires_encrypted_endpoint)
            }

            val newDns = DnsServer(
                name = trimmedName,
                primaryIp = trimmedPrimary,
                secondaryIp = trimmedSec,
                isCustom = true,
                isActive = false,
                allowPlaintextFallback = allowPlaintextFallback,
                primaryDohUrl = trimmedPrimaryDohUrl,
                primaryDohBootstrapIps = DohEndpointConfiguration
                    .parseBootstrapIpAddresses(trimmedPrimaryBootstrap)
                    ?.takeIf { it.isNotEmpty() }
                    ?.joinToString(","),
                secondaryDohUrl = trimmedSecondaryDohUrl,
                secondaryDohBootstrapIps = DohEndpointConfiguration
                    .parseBootstrapIpAddresses(trimmedSecondaryBootstrap)
                    ?.takeIf { it.isNotEmpty() }
                    ?.joinToString(",")
            )
            try {
                val duplicate = db.withTransaction {
                    val index = DnsResolverIndex(dnsDao.getDnsServersList())
                    when {
                        index.hasName(trimmedName) ->
                            application.getString(R.string.resolver_duplicate_name, trimmedName)
                        index.hasAddress(trimmedPrimary, trimmedSec) ->
                            application.getString(R.string.resolver_duplicate_addresses)
                        index.hasPrimary(trimmedPrimary) ->
                            application.getString(R.string.resolver_duplicate_primary_ip, trimmedPrimary)
                        else -> {
                            dnsDao.insertDnsServer(newDns)
                            null
                        }
                    }
                }
                if (duplicate != null) return@withContext duplicate
                addLog(application.getString(R.string.resolver_custom_added_log, newDns.name, newDns.primaryIp))
                null
            } catch (exception: CancellationException) {
                throw exception
            } catch (exception: Exception) {
                logError("DnsVpnViewModel", "Failed to add custom DNS server", exception)
                application.getString(R.string.resolver_add_failed)
            }
        }
    }

    fun deleteDnsServer(server: DnsServer) {
        val resolverNoticeCommand = beginResolverCommandNotice()
        val persisted = AtomicBoolean(false)
        val operations = resolverCommandOperations
        val submission = resolverCommandCoordinator.submit { revision ->
            if (!operations.deleteDnsServerSafely(server.id)) {
                ResolverCommandApplyStatus.NOT_SAVED
            } else {
                persisted.set(true)
                val activeServer = operations.getActiveDnsServer()
                if (resolverCommandCoordinator.dispatchIfCurrent(revision, activeServer, operations.dispatch)) {
                    ResolverCommandApplyStatus.APPLIED
                } else {
                    ResolverCommandApplyStatus.SAVED_UNSYNCED
                }
            }
        }
        resolverCommandWaiterScope.launch(Dispatchers.IO) {
            when (val result = awaitResolverCommandResult(submission.result, persisted)) {
                is ResolverCommandResult.Completed -> {
                    when (result.value) {
                        ResolverCommandApplyStatus.NOT_SAVED -> {
                            addLog(application.getString(R.string.resolver_delete_last_log))
                            publishResolverNotice(
                                resolverNoticeCommand,
                                application.getString(R.string.resolver_delete_last)
                            )
                        }
                        ResolverCommandApplyStatus.SAVED_UNSYNCED -> {
                            addLog(application.getString(R.string.resolver_delete_saved_unsynced))
                            publishResolverNotice(
                                resolverNoticeCommand,
                                application.getString(R.string.resolver_delete_saved_unsynced)
                            )
                        }
                        ResolverCommandApplyStatus.APPLIED -> {
                            publishResolverNotice(resolverNoticeCommand, null)
                            addLog(application.getString(R.string.resolver_deleted_log, server.name))
                        }
                    }
                }
                is ResolverCommandResult.Failed -> {
                    reportResolverCommandFailure(
                        "DNS deletion command failed",
                        result.cause,
                        if (result.persisted) {
                            application.getString(R.string.resolver_delete_saved_unsynced)
                        } else {
                            application.getString(R.string.resolver_delete_not_saved)
                        },
                        resolverNoticeCommand
                    )
                }
            }
        }
    }

}
