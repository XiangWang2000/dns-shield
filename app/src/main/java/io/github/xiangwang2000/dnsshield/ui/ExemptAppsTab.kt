package io.github.xiangwang2000.dnsshield.ui

import android.graphics.drawable.Drawable
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.CheckBox
import androidx.compose.material.icons.filled.CheckBoxOutlineBlank
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.ui.theme.ColorBorder
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextPrimary
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextSecondary
import io.github.xiangwang2000.dnsshield.ui.theme.CyberEmerald
import io.github.xiangwang2000.dnsshield.ui.theme.CyberSky
import io.github.xiangwang2000.dnsshield.ui.theme.DarkSurface
import io.github.xiangwang2000.dnsshield.viewmodel.AppIconCache
import io.github.xiangwang2000.dnsshield.viewmodel.AppInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun ExemptAppsTab(
    appSearchQuery: String,
    onSearchChange: (String) -> Unit,
    filteredApps: List<AppInfo>,
    isLoading: Boolean,
    onToggleBypass: (String, String, Boolean) -> Unit,
    infoCardVisible: Boolean,
    onInfoCardVisibleChange: (Boolean) -> Unit,
    appLoadError: String? = null,
    onRetryLoadApps: () -> Unit = {}
) {
    var retryRequested by remember(appLoadError, isLoading) { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("app_exempt_list"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "exempt_apps_heading") {
            Text(
                text = stringResource(R.string.management_exempt_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
                color = ColorTextPrimary
            )
        }

        if (infoCardVisible) {
            item(key = "exempt_apps_info") {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(start = 14.dp, top = 8.dp, end = 6.dp, bottom = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Default.Info,
                            contentDescription = null,
                            tint = CyberSky,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = stringResource(R.string.management_exempt_info),
                            modifier = Modifier.weight(1f),
                            style = MaterialTheme.typography.bodyMedium,
                            color = ColorTextPrimary
                        )
                        IconButton(
                            onClick = { onInfoCardVisibleChange(false) },
                            modifier = Modifier.size(48.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Close,
                                contentDescription = stringResource(R.string.management_close_help),
                                tint = ColorTextSecondary
                            )
                        }
                    }
                }
            }
        }

        item(key = "exempt_apps_search") {
            OutlinedTextField(
                value = appSearchQuery,
                onValueChange = onSearchChange,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("app_search_input"),
                label = { Text(stringResource(R.string.management_search_app_label)) },
                placeholder = { Text(stringResource(R.string.management_search_app_hint)) },
                leadingIcon = {
                    Icon(Icons.Default.Search, contentDescription = null)
                },
                trailingIcon = {
                    when {
                        appSearchQuery.isNotEmpty() -> IconButton(
                            onClick = { onSearchChange("") },
                            modifier = Modifier.size(48.dp)
                        ) {
                            Icon(Icons.Default.Close, contentDescription = stringResource(R.string.management_clear_search))
                        }
                        !infoCardVisible -> IconButton(
                            onClick = { onInfoCardVisibleChange(true) },
                            modifier = Modifier.size(48.dp)
                        ) {
                            Icon(Icons.Default.Info, contentDescription = stringResource(R.string.management_show_help), tint = CyberSky)
                        }
                    }
                },
                singleLine = true
            )
        }

        if (appLoadError != null && !isLoading) {
            item(key = "exempt_apps_error") {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth().testTag("app_load_error").semantics { liveRegion = LiveRegionMode.Polite }
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = appLoadError.takeIf { it.isNotBlank() }
                                ?: stringResource(R.string.management_app_load_error),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onErrorContainer
                        )
                        Button(
                            onClick = {
                                if (!isLoading && !retryRequested) {
                                    retryRequested = true
                                    onRetryLoadApps()
                                }
                            },
                            enabled = !isLoading && !retryRequested,
                            modifier = Modifier.heightIn(min = 48.dp)
                                .testTag("retry_load_apps_button")
                        ) {
                            Text(
                                if (isLoading || retryRequested) stringResource(R.string.management_reload_progress) else stringResource(R.string.management_reload_apps)
                            )
                        }
                    }
                }
            }
        }

        when {
            isLoading && filteredApps.isEmpty() -> item(key = "exempt_apps_loading") {
                LoadingMessage(stringResource(R.string.management_loading_apps))
            }

            appLoadError != null && filteredApps.isEmpty() -> Unit

            filteredApps.isEmpty() -> item(key = "exempt_apps_empty") {
                EmptyMessage(
                    icon = Icons.Default.Android,
                    title = if (appSearchQuery.isBlank()) {
                        stringResource(R.string.management_no_visible_apps)
                    } else {
                        stringResource(R.string.management_no_matching_apps)
                    },
                    description = if (appSearchQuery.isBlank()) {
                        stringResource(R.string.management_apps_launcher_only)
                    } else {
                        stringResource(R.string.management_apps_try_another_search)
                    }
                )
            }

            else -> items(filteredApps, key = { it.packageName }) { app ->
                val shape = RoundedCornerShape(12.dp)
                Surface(
                    shape = shape,
                    color = DarkSurface,
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, ColorBorder, shape)
                        .toggleable(
                            value = app.isBypassed,
                            role = Role.Checkbox,
                            onValueChange = { checked ->
                                onToggleBypass(app.packageName, app.appName, checked)
                            }
                        )
                        .testTag("checkbox_" + app.packageName)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = 72.dp)
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        AppIconAsync(
                            packageName = app.packageName,
                            modifier = Modifier
                                .size(44.dp)
                                .clip(RoundedCornerShape(10.dp))
                        )
                        Spacer(Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = app.appName,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = ColorTextPrimary
                            )
                            Text(
                                text = app.packageName,
                                style = MaterialTheme.typography.bodySmall,
                                color = ColorTextSecondary
                            )
                            if (!app.hasLauncherEntry) {
                                Text(
                                    text = stringResource(R.string.management_excluded_app_unavailable),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.tertiary,
                                    modifier = Modifier.testTag("excluded_app_unavailable_" + app.packageName)
                                )
                            }
                        }
                        Spacer(Modifier.width(8.dp))
                        Icon(
                            imageVector = if (app.isBypassed) {
                                Icons.Default.CheckBox
                            } else {
                                Icons.Default.CheckBoxOutlineBlank
                            },
                            contentDescription = null,
                            tint = if (app.isBypassed) CyberEmerald else ColorTextSecondary,
                            modifier = Modifier.size(28.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AppIconAsync(packageName: String, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    var iconDrawable by remember(packageName) {
        mutableStateOf(AppIconCache.get(packageName))
    }

    if (iconDrawable == null) {
        LaunchedEffect(packageName) {
            val drawable = withContext(Dispatchers.IO) {
                runCatching {
                    context.packageManager.getApplicationIcon(packageName)
                }.getOrNull()
            }
            if (drawable != null) {
                AppIconCache.put(packageName, drawable)
                iconDrawable = drawable
            }
        }
    }

    val currentDrawable = iconDrawable
    if (currentDrawable != null) {
        Image(
            painter = remember(currentDrawable) { DrawablePainter(currentDrawable) },
            contentDescription = null,
            contentScale = ContentScale.Fit,
            modifier = modifier
        )
    } else {
        Box(
            modifier = modifier
                .background(ColorBorder, RoundedCornerShape(10.dp)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = Icons.Default.Android,
                contentDescription = null,
                tint = ColorTextSecondary
            )
        }
    }
}

@Composable
private fun LoadingMessage(message: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 24.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically
    ) {
        CircularProgressIndicator(
            modifier = Modifier.size(24.dp),
            color = CyberEmerald,
            strokeWidth = 2.dp
        )
        Spacer(Modifier.width(12.dp))
        Text(message, style = MaterialTheme.typography.bodyLarge, color = ColorTextSecondary)
    }
}

/** Draws each [Drawable] directly to avoid creating an AndroidView per visible app. */
private class DrawablePainter(private val drawable: Drawable) : Painter() {
    override val intrinsicSize: Size
        get() = Size(
            drawable.intrinsicWidth.toFloat().coerceAtLeast(1f),
            drawable.intrinsicHeight.toFloat().coerceAtLeast(1f)
        )

    override fun DrawScope.onDraw() {
        drawIntoCanvas { canvas ->
            drawable.setBounds(0, 0, size.width.toInt(), size.height.toInt())
            drawable.draw(canvas.nativeCanvas)
        }
    }
}
