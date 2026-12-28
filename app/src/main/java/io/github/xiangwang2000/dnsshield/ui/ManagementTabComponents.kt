package io.github.xiangwang2000.dnsshield.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextPrimary
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextSecondary
import io.github.xiangwang2000.dnsshield.ui.theme.CyberAmber
import io.github.xiangwang2000.dnsshield.ui.theme.CyberCrimson
import io.github.xiangwang2000.dnsshield.ui.theme.CyberEmerald
import io.github.xiangwang2000.dnsshield.ui.theme.CyberEmeraldGlow
import io.github.xiangwang2000.dnsshield.ui.theme.CyberSky

@Composable
internal fun EmptyMessage(
    icon: ImageVector,
    title: String,
    description: String
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 28.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = CyberSky,
            modifier = Modifier.size(36.dp)
        )
        Text(
            text = title,
            style = MaterialTheme.typography.titleMedium,
            color = ColorTextPrimary,
            textAlign = TextAlign.Center
        )
        Text(
            text = description,
            style = MaterialTheme.typography.bodyMedium,
            color = ColorTextSecondary,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
internal fun LogModeChoice(
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Row(
        modifier = modifier
            .defaultMinSize(minHeight = 48.dp)
            .selectable(
                selected = selected,
                role = Role.RadioButton,
                onClick = onClick
            )
            .padding(horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RadioButton(selected = selected, onClick = null)
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = if (selected) CyberEmerald else ColorTextPrimary
        )
    }
}

internal fun getLogColor(log: String): Color {
    // Only the leading status marker is trusted. Domain and app names may contain arbitrary words.
    val message = log.substringAfter("] ", log)
    return when {
        message.startsWith("🛡") -> CyberAmber
        message.startsWith("✓") -> CyberEmeraldGlow
        message.startsWith("✗") -> CyberCrimson
        else -> ColorTextPrimary
    }
}
