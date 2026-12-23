package io.github.xiangwang2000.dnsshield.viewmodel

import android.app.Application
import android.content.Intent
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.blocking.PublicSuffixResolverOwner
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleValidation
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleValidator
import io.github.xiangwang2000.dnsshield.data.DnsDao
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.service.DnsVpnService
import io.github.xiangwang2000.dnsshield.service.VpnLifecycleState
import io.github.xiangwang2000.dnsshield.logError
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal class DomainRulesController(
    private val application: Application,
    private val dnsDao: DnsDao,
    private val publicSuffixResolverOwner: Lazy<PublicSuffixResolverOwner>,
    private val infoCardVisible: StateFlow<Boolean>,
    private val scope: CoroutineScope,
    private val addLog: (String) -> Unit
) {
    private val _domainRuleSearchQuery = MutableStateFlow("")
    val userDomainRules = dnsDao.getUserDomainRulesFlow().stateIn(
        scope = scope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )
    private val _blockedEvents = MutableStateFlow(DnsVpnService.liveDecisionEventsFlow.value)
    val blockedEvents = _blockedEvents.asStateFlow()
    val searchQuery = _domainRuleSearchQuery.asStateFlow()

    val state: Flow<DomainRulesAndEventsState> = combine(
        userDomainRules,
        searchQuery,
        blockedEvents,
        infoCardVisible
    ) { rules, query, events, infoVisible ->
        DomainRulesAndEventsState(rules, query, events, infoVisible)
    }

    init {
        scope.launch {
            DnsVpnService.liveDecisionEventsFlow.collect { _blockedEvents.value = it }
        }
    }

    fun setDomainRuleSearchQuery(query: String) {
        _domainRuleSearchQuery.value = query
    }

    suspend fun saveDomainRule(
        input: String,
        action: DomainRuleAction,
        includeSubdomains: Boolean,
        expectedRevision: String? = null
    ): DomainRuleSaveResult = withContext(Dispatchers.IO) {
        val resolver = if (includeSubdomains) {
            publicSuffixResolverOwner.value.resolverOrNull()
        } else {
            null
        }
        val rule = when (
            val validation = UserDomainRuleValidator.validate(
                domain = input,
                action = action,
                includeSubdomains = includeSubdomains,
                resolver = resolver
            )
        ) {
            is UserDomainRuleValidation.Valid -> validation.rule
            is UserDomainRuleValidation.Invalid -> return@withContext DomainRuleSaveResult.ValidationError(
                when (validation.reason) {
                    UserDomainRuleValidation.Reason.INVALID_DOMAIN -> application.getString(R.string.rule_invalid_domain)
                    UserDomainRuleValidation.Reason.PUBLIC_SUFFIX_RESOLVER_UNAVAILABLE ->
                        application.getString(R.string.rule_suffix_unavailable)
                    UserDomainRuleValidation.Reason.PUBLIC_SUFFIX_DOMAIN ->
                        application.getString(R.string.rule_public_suffix_subdomains)
                }
            )
        }

        val entity = UserDomainRuleEntity(
            domain = rule.domain,
            action = rule.action.name,
            includeSubdomains = rule.includeSubdomains
        )
        try {
            if (!dnsDao.saveUserDomainRule(entity, expectedRevision)) {
                return@withContext DomainRuleSaveResult.Conflict(
                    dnsDao.getUserDomainRule(rule.domain, rule.includeSubdomains)
                )
            }
            addLog(application.getString(R.string.rule_saved_log, rule.domain, rule.action.name))
            requestDomainPolicyReload()
            DomainRuleSaveResult.Saved
        } catch (exception: CancellationException) {
            throw exception
        } catch (exception: Exception) {
            logError("DnsVpnViewModel", "Failed to save user domain rule", exception)
            DomainRuleSaveResult.ValidationError(
                application.getString(R.string.rule_save_error, exception.localizedMessage ?: application.getString(R.string.database_error))
            )
        }
    }

    suspend fun deleteDomainRule(rule: UserDomainRuleEntity) = withContext(Dispatchers.IO) {
        try {
            dnsDao.deleteUserDomainRule(rule.domain, rule.includeSubdomains)
            addLog(application.getString(R.string.rule_deleted_log, rule.domain))
            requestDomainPolicyReload()
        } catch (exception: CancellationException) {
            throw exception
        } catch (exception: Exception) {
            logError("DnsVpnViewModel", "Failed to delete user domain rule", exception)
            addLog(application.getString(R.string.rule_delete_error, rule.domain, exception.localizedMessage ?: application.getString(R.string.database_error)))
            throw exception
        }
    }

    suspend fun allowBlockedDomain(domain: String): DomainRuleUndoToken = withContext(Dispatchers.IO) {
        val validated = UserDomainRuleValidator.validate(
            domain = domain,
            action = DomainRuleAction.ALLOW,
            includeSubdomains = false
        ) as? UserDomainRuleValidation.Valid
            ?: throw IllegalArgumentException(application.getString(R.string.rule_blocked_event_invalid))
        val rule = UserDomainRuleEntity(
            domain = validated.rule.domain,
            action = DomainRuleAction.ALLOW.name,
            includeSubdomains = false
        )
        val previous = dnsDao.replaceUserDomainRule(rule)
        addLog(application.getString(R.string.rule_allowed_log, rule.domain))
        requestDomainPolicyReload()
        DomainRuleUndoToken(
            domain = rule.domain,
            includeSubdomains = false,
            expectedRevision = rule.revision,
            previous = previous
        )
    }

    suspend fun undoDomainRule(token: DomainRuleUndoToken): Boolean = withContext(Dispatchers.IO) {
        val restored = dnsDao.restoreUserDomainRule(
            domain = token.domain,
            includeSubdomains = token.includeSubdomains,
            expectedRevision = token.expectedRevision,
            previous = token.previous
        )
        if (restored) {
            addLog(application.getString(R.string.rule_undone_log, token.domain))
            requestDomainPolicyReload()
        }
        restored
    }

    fun requestDomainPolicyReload() {
        val lifecycleState = DnsVpnService.lifecycleStateFlow.value
        if (lifecycleState != VpnLifecycleState.STARTING && lifecycleState != VpnLifecycleState.RUNNING) {
            return
        }
        val intent = Intent(application, DnsVpnService::class.java).apply {
            action = DnsVpnService.ACTION_RELOAD_DOMAIN_POLICY
        }
        try {
            application.startService(intent)
        } catch (exception: Exception) {
            logError("DnsVpnViewModel", "Failed to request active domain policy reload", exception)
            addLog(application.getString(R.string.rule_restart_required_log))
        }
    }

}
