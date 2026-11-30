package io.github.xiangwang2000.dnsshield.blocking

import android.content.res.Resources
import androidx.annotation.StringRes
import io.github.xiangwang2000.dnsshield.R

enum class RuleBlocklistSource {
    NOT_LOADED,
    BUILT_IN,
    APK_BUNDLED,
    PRIVATE_OVERRIDE
}

enum class RuleBlocklistValidation {
    BUILT_IN,
    APK_VERIFIED,
    PRIVATE_STRUCTURE_CHECKED
}

data class RuleSourceMetadata(
    val name: String,
    val revision: String?,
    val sourceDate: String?
)

data class RulePolicyStatus(
    val source: RuleBlocklistSource = RuleBlocklistSource.BUILT_IN,
    val sourceName: String = "",
    val sourceRevision: String? = null,
    val sourceDate: String? = null,
    val entryCount: Int? = null,
    val validation: RuleBlocklistValidation = RuleBlocklistValidation.BUILT_IN,
    val degradationReason: RulePolicyMessage? = null,
    val publicSuffixStatus: PublicSuffixResolverStatus = PublicSuffixResolverStatus.NotLoaded,
    val reloadError: String? = null
) {
    companion object {
        val NotLoaded = RulePolicyStatus(source = RuleBlocklistSource.NOT_LOADED)
    }
}

/** A localized diagnostic and its data, independent of the locale in which the policy was loaded. */
data class RulePolicyMessage(
    @StringRes val resourceId: Int,
    val arguments: List<Any> = emptyList()
) {
    fun resolve(resources: Resources): String = resources.getString(
        resourceId,
        *arguments.map { if (it is RulePolicyMessage) it.resolve(resources) else it }.toTypedArray()
    )
}

internal object DomainPolicyDiagnostics {
    fun details(status: RulePolicyStatus): List<RulePolicyMessage> = buildList {
        when (status.source) {
            RuleBlocklistSource.NOT_LOADED -> {
                add(RulePolicyMessage(R.string.rule_policy_source_unloaded))
                status.reloadError?.let { add(RulePolicyMessage(R.string.rule_policy_reload_failed, listOf(it))) }
                return@buildList
            }
            RuleBlocklistSource.BUILT_IN -> add(RulePolicyMessage(R.string.rule_policy_source_builtin))
            RuleBlocklistSource.APK_BUNDLED -> add(
                RulePolicyMessage(
                    R.string.rule_policy_source_bundled,
                    listOf(status.sourceName.takeIf(String::isNotBlank) ?: RulePolicyMessage(R.string.rule_policy_bundled_name))
                )
            )
            RuleBlocklistSource.PRIVATE_OVERRIDE -> add(RulePolicyMessage(R.string.rule_policy_source_override))
        }
        add(
            status.sourceRevision?.let { RulePolicyMessage(R.string.rule_policy_revision, listOf(it)) }
                ?: RulePolicyMessage(R.string.rule_policy_revision_unknown)
        )
        add(
            status.sourceDate?.let { RulePolicyMessage(R.string.rule_policy_date, listOf(it)) }
                ?: RulePolicyMessage(R.string.rule_policy_date_unknown)
        )
        status.entryCount?.let { add(RulePolicyMessage(R.string.rule_policy_rule_count, listOf(it))) }
        add(
            RulePolicyMessage(
                when (status.validation) {
                    RuleBlocklistValidation.BUILT_IN -> R.string.rule_policy_builtin_status
                    RuleBlocklistValidation.APK_VERIFIED -> R.string.rule_policy_bundle_verified
                    RuleBlocklistValidation.PRIVATE_STRUCTURE_CHECKED -> R.string.rule_policy_override_checked
                }
            )
        )
        status.degradationReason?.let { add(RulePolicyMessage(R.string.rule_policy_degradation, listOf(it))) }
        when (val suffix = status.publicSuffixStatus) {
            PublicSuffixResolverStatus.NotLoaded -> Unit
            is PublicSuffixResolverStatus.Loaded -> add(
                RulePolicyMessage(R.string.rule_policy_psl_loaded, listOf(suffix.exactRules, suffix.wildcardRules, suffix.exceptionRules))
            )
            is PublicSuffixResolverStatus.Rejected -> add(
                RulePolicyMessage(R.string.rule_policy_psl_exact_only, listOf(suffix.reason))
            )
        }
        status.reloadError?.let { add(RulePolicyMessage(R.string.rule_policy_reload_retained, listOf(it))) }
    }

    fun message(status: CompiledBlocklistStatus): RulePolicyMessage = when (status) {
        CompiledBlocklistStatus.NotConfigured -> RulePolicyMessage(R.string.rule_policy_no_compiled_list)
        is CompiledBlocklistStatus.Loaded ->
            RulePolicyMessage(R.string.rule_policy_compiled_loaded, listOf(status.entryCount))
        is CompiledBlocklistStatus.Rejected ->
            RulePolicyMessage(R.string.rule_policy_compiled_rejected, listOf(status.reason))
    }
}
