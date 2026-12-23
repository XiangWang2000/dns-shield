package io.github.xiangwang2000.dnsshield.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.service.DnsDecision
import io.github.xiangwang2000.dnsshield.service.DnsDecisionEvent
import io.github.xiangwang2000.dnsshield.service.DnsDecisionReason
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextPrimary
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextSecondary
import io.github.xiangwang2000.dnsshield.ui.theme.CyberEmerald
import java.util.Locale

@Composable
internal fun DomainDecisionEventRow(
    event: DnsDecisionEvent,
    hasAllowRule: Boolean,
    isPending: Boolean,
    locale: Locale,
    onCopyDomain: (String) -> Unit,
    onAllowDomain: (String) -> Unit
) {
    val bringIntoView = remember(event.id) { BringIntoViewRequester() }
    LaunchedEffect(hasAllowRule, isPending) {
        if (hasAllowRule && isPending) bringIntoView.bringIntoView()
    }

    Card(
        modifier = Modifier.fillMaxWidth().testTag("decision_event_${event.id}"),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = 68.dp)
                .padding(start = 16.dp, end = 8.dp, top = 12.dp, bottom = 12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = event.domain,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Medium,
                    color = ColorTextPrimary,
                    modifier = Modifier.weight(1f).testTag("domain_log_text_${event.id}")
                )
                IconButton(
                    onClick = { onCopyDomain(event.domain) },
                    modifier = Modifier.size(48.dp).testTag("copy_domain_${event.id}")
                ) {
                    Icon(
                        imageVector = Icons.Default.ContentCopy,
                        contentDescription = stringResource(R.string.management_copy_domain_description, event.domain),
                        tint = ColorTextSecondary
                    )
                }
            }

            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                val decisionLabel = if (event.decision == DnsDecision.BLOCK) {
                    stringResource(R.string.management_decision_blocked)
                } else {
                    stringResource(R.string.management_decision_allowed)
                }
                val reasonLabel = when (event.reason) {
                    DnsDecisionReason.USER_RULE -> stringResource(R.string.management_reason_user_rule)
                    DnsDecisionReason.PROTECTION_LIST -> stringResource(R.string.management_reason_blocklist)
                }
                val time = java.text.SimpleDateFormat("yyyy/MM/dd HH:mm:ss", locale)
                    .format(java.util.Date(event.occurredAtMillis))
                Text(
                    text = stringResource(R.string.management_decision_latest_summary, decisionLabel, reasonLabel),
                    style = MaterialTheme.typography.bodySmall,
                    color = ColorTextSecondary
                )
                Text(
                    text = stringResource(R.string.management_decision_count_summary, time, event.recordCount),
                    style = MaterialTheme.typography.bodySmall,
                    color = ColorTextSecondary,
                    modifier = Modifier.testTag("decision_event_summary_${event.id}")
                )
            }

            if (event.decision == DnsDecision.BLOCK && hasAllowRule) {
                Row(
                    modifier = Modifier.fillMaxWidth().bringIntoViewRequester(bringIntoView),
                    horizontalArrangement = Arrangement.End
                ) {
                    Text(
                        text = stringResource(R.string.management_rule_currently_allows),
                        style = MaterialTheme.typography.bodySmall,
                        color = CyberEmerald,
                        modifier = Modifier.testTag("allowed_rule_${event.id}")
                    )
                }
            } else if (event.decision == DnsDecision.BLOCK && '_' !in event.domain) {
                Row(
                    modifier = Modifier.fillMaxWidth().bringIntoViewRequester(bringIntoView),
                    horizontalArrangement = Arrangement.End
                ) {
                    TextButton(
                        onClick = { onAllowDomain(event.domain) },
                        enabled = !isPending,
                        modifier = Modifier.heightIn(min = 48.dp).testTag("allow_blocked_${event.id}")
                    ) {
                        if (isPending) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.management_processing))
                        } else {
                            Text(stringResource(R.string.management_allow_once))
                        }
                    }
                }
            }
        }
    }
}
