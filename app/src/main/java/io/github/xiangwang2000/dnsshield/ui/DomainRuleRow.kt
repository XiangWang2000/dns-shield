package io.github.xiangwang2000.dnsshield.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextPrimary
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextSecondary

@Composable
internal fun DomainRuleRow(
    rule: UserDomainRuleEntity,
    onDelete: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = 72.dp)
                .padding(start = 16.dp, end = 8.dp, top = 10.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = rule.domain,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Medium,
                    color = ColorTextPrimary
                )
                val actionLabel = if (rule.action.equals("ALLOW", ignoreCase = true)) {
                    stringResource(R.string.management_domain_action_allow)
                } else {
                    stringResource(R.string.management_domain_action_block)
                }
                val scopeLabel = if (rule.includeSubdomains) {
                    stringResource(R.string.management_include_subdomains)
                } else {
                    stringResource(R.string.management_domain_only)
                }
                Text(
                    text = stringResource(R.string.management_rule_summary, actionLabel, scopeLabel),
                    style = MaterialTheme.typography.bodyMedium,
                    color = ColorTextSecondary
                )
            }
            IconButton(
                onClick = onDelete,
                modifier = Modifier.size(48.dp).testTag("delete_domain_rule_${rule.id}")
            ) {
                Icon(
                    imageVector = Icons.Default.DeleteOutline,
                    contentDescription = stringResource(R.string.management_domain_rule_delete_description, rule.domain),
                    tint = ColorTextSecondary
                )
            }
        }
    }
}
