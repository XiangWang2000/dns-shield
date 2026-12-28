package io.github.xiangwang2000.dnsshield.blocking

/** Matches normalized DNS names without side effects so decisions can be cached. */
fun interface DomainMatcher {
    fun shouldBlock(domain: String): Boolean

    fun decisionFor(domain: String): DomainPolicyDecision =
        if (shouldBlock(domain)) DomainPolicyDecision.LIST_BLOCK else DomainPolicyDecision.DEFAULT_ALLOW
}

/** The cached outcome also identifies which decisions belong in the user's event history. */
enum class DomainPolicyDecision(val blocked: Boolean) {
    DEFAULT_ALLOW(false),
    USER_ALLOW(false),
    USER_BLOCK(true),
    LIST_BLOCK(true)
}

/** Matches whole domains, configured suffixes and exact labels. */
class BuiltInDomainMatcher : DomainMatcher {
    private val exactBlocks = setOf(
        "doubleclick.net",
        "admob.com",
        "adservice.google.com",
        "amazon-adsystem.com",
        "pagead2.googlesyndication.com",
        "googleads.g.doubleclick.net",
        "analytics.google.com",
        "crashlytics.com",
        "adnxs.com",
        "adcolony.com",
        "scorecardresearch.com",
        "hotjar.com",
        "adjust.com",
        "appsflyer.com"
    )

    private val suffixBlocks = listOf(
        ".doubleclick.net",
        ".admob.com",
        ".amazon-adsystem.com",
        ".analytics.google.com",
        ".adnxs.com",
        ".adcolony.com",
        ".adservice.google.com",
        ".scorecardresearch.com",
        ".hotjar.com",
        ".telemetry.mozilla.org",
        ".adjust.com",
        ".appsflyer.com"
    )

    private val exactBlockedLabels = setOf(
        "ads",
        "tracker",
        "telemetry",
        "analytics",
        "crashlytics"
    )

    override fun shouldBlock(domain: String): Boolean {
        val normalized = normalize(domain)
        if (normalized.isEmpty() || normalized == "unknown") return false

        if (normalized in exactBlocks) return true
        for (suffix in suffixBlocks) {
            if (normalized.endsWith(suffix)) return true
        }
        return containsExactBlockedLabel(normalized)
    }

    private fun containsExactBlockedLabel(domain: String): Boolean {
        var labelStart = 0
        while (labelStart < domain.length) {
            val separator = domain.indexOf('.', labelStart)
            val labelEnd = if (separator >= 0) separator else domain.length
            val labelLength = labelEnd - labelStart

            for (blockedLabel in exactBlockedLabels) {
                if (blockedLabel.length == labelLength &&
                    domain.regionMatches(labelStart, blockedLabel, 0, labelLength)
                ) {
                    return true
                }
            }

            if (separator < 0) break
            labelStart = separator + 1
        }
        return false
    }

    internal fun normalize(domain: String): String = domain.lowercase().trim()
}
