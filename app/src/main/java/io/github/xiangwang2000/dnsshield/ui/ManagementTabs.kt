package io.github.xiangwang2000.dnsshield.ui

import android.content.ClipData
import android.graphics.drawable.Drawable
import android.os.Build
import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.CheckBox
import androidx.compose.material.icons.filled.CheckBoxOutlineBlank
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.res.stringResource
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.blocking.DomainNameNormalizer
import io.github.xiangwang2000.dnsshield.blocking.DomainRuleAction
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRule
import io.github.xiangwang2000.dnsshield.blocking.UserDomainRuleMatcher
import io.github.xiangwang2000.dnsshield.data.UserDomainRuleEntity
import io.github.xiangwang2000.dnsshield.service.DnsDecision
import io.github.xiangwang2000.dnsshield.service.DnsDecisionEvent
import io.github.xiangwang2000.dnsshield.service.DnsDecisionReason
import io.github.xiangwang2000.dnsshield.ui.theme.ColorBorder
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextPrimary
import io.github.xiangwang2000.dnsshield.ui.theme.ColorTextSecondary
import io.github.xiangwang2000.dnsshield.ui.theme.CyberAmber
import io.github.xiangwang2000.dnsshield.ui.theme.CyberCrimson
import io.github.xiangwang2000.dnsshield.ui.theme.CyberEmerald
import io.github.xiangwang2000.dnsshield.ui.theme.CyberEmeraldGlow
import io.github.xiangwang2000.dnsshield.ui.theme.CyberSky
import io.github.xiangwang2000.dnsshield.ui.theme.DarkSurface
import io.github.xiangwang2000.dnsshield.viewmodel.AppIconCache
import io.github.xiangwang2000.dnsshield.viewmodel.LocalBlocklistController
import io.github.xiangwang2000.dnsshield.viewmodel.AppInfo
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleSaveResult
import io.github.xiangwang2000.dnsshield.viewmodel.DomainRuleUndoToken
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun ExemptAppsTab(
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
fun AppIconAsync(packageName: String, modifier: Modifier = Modifier) {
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
internal fun DomainRulesTab(
    rules: List<UserDomainRuleEntity>,
    searchQuery: String,
    onSearchChange: (String) -> Unit,
    onSaveRule: suspend (String, DomainRuleAction, Boolean, String?) -> DomainRuleSaveResult,
    onDeleteRule: suspend (UserDomainRuleEntity) -> Unit,
    localBlocklists: LocalBlocklistController? = null
) {
    var showAddDialog by rememberSaveable { mutableStateOf(false) }
    var domainInput by rememberSaveable { mutableStateOf("") }
    var selectedAction by rememberSaveable { mutableStateOf(DomainRuleAction.ALLOW) }
    var includeSubdomains by rememberSaveable { mutableStateOf(false) }
    var validationError by remember { mutableStateOf<String?>(null) }
    var isSaving by remember { mutableStateOf(false) }
    var showRuleConflict by remember { mutableStateOf(false) }
    var conflictingRule by remember { mutableStateOf<UserDomainRuleEntity?>(null) }
    var pendingDeleteRule by remember { mutableStateOf<UserDomainRuleEntity?>(null) }
    var deleteError by remember { mutableStateOf<String?>(null) }
    var isDeleting by remember { mutableStateOf(false) }
    var showLocalBlocklistManager by rememberSaveable { mutableStateOf(false) }
    val localizedResources = LocalResources.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val dialogScrollState = rememberScrollState()
    LaunchedEffect(validationError) {
        if (validationError != null) dialogScrollState.scrollTo(0)
    }

    val filteredRules = remember(rules, searchQuery) {
        if (searchQuery.isBlank()) {
            rules
        } else {
            val searchTerms = listOfNotNull(
                searchQuery.trim().takeIf { it.isNotEmpty() },
                DomainNameNormalizer.normalize(searchQuery)
            ).distinct()
            rules.filter { rule ->
                searchTerms.any { term -> rule.domain.contains(term, ignoreCase = true) }
            }
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .testTag("domain_rules_list"),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item(key = "domain_rules_heading") {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = stringResource(R.string.management_domain_rules_heading),
                            style = MaterialTheme.typography.titleLarge,
                            color = ColorTextPrimary
                        )
                        Button(
                            onClick = {
                                domainInput = ""
                                selectedAction = DomainRuleAction.ALLOW
                                includeSubdomains = false
                                validationError = null
                                showAddDialog = true
                            },
                            modifier = Modifier
                                .defaultMinSize(minHeight = 48.dp)
                                .testTag("add_domain_rule_button")
                        ) {
                            Text(stringResource(R.string.management_add))
                        }
                    }
                    Text(
                        text = stringResource(R.string.management_domain_rules_priority),
                        style = MaterialTheme.typography.bodyMedium,
                        color = ColorTextSecondary
                    )
                    localBlocklists?.let { controller ->
                        TextButton(
                            onClick = { showLocalBlocklistManager = true },
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("local_blocklist_manage_open")
                        ) {
                            Text(stringResource(R.string.local_blocklist_manage))
                        }
                        if (showLocalBlocklistManager) {
                            LocalBlocklistManager(
                                controller = controller,
                                onClose = { showLocalBlocklistManager = false }
                            )
                        }
                    }
                }
            }

            item(key = "domain_rules_search") {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = onSearchChange,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("domain_rules_search"),
                    singleLine = true,
                    label = { Text(stringResource(R.string.management_domain_search_label)) },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                    trailingIcon = if (searchQuery.isNotEmpty()) {
                        {
                            IconButton(
                                onClick = { onSearchChange("") },
                                modifier = Modifier.size(48.dp)
                            ) {
                                Icon(Icons.Default.Close, contentDescription = stringResource(R.string.management_clear_search))
                            }
                        }
                    } else {
                        null
                    }
                )
            }

            if (filteredRules.isEmpty()) {
                item(key = "domain_rules_empty") {
                    EmptyMessage(
                        icon = Icons.Default.Search,
                        title = if (searchQuery.isBlank()) {
                            stringResource(R.string.management_no_domain_rules)
                        } else {
                            stringResource(R.string.management_no_matching_domain_rules)
                        },
                        description = if (searchQuery.isBlank()) {
                            stringResource(R.string.management_domain_rules_empty_description)
                        } else {
                            stringResource(R.string.management_domain_rules_try_another_search)
                        }
                    )
                }
            } else {
                items(filteredRules, key = { it.id }) { rule ->
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surface
                        )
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
                                val actionLabel = if (
                                    rule.action.equals("ALLOW", ignoreCase = true)
                                ) stringResource(R.string.management_domain_action_allow) else stringResource(R.string.management_domain_action_block)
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
                                onClick = {
                                    deleteError = null
                                    pendingDeleteRule = rule
                                },
                                modifier = Modifier
                                    .size(48.dp)
                                    .testTag("delete_domain_rule_" + rule.id)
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
            }
        }

        SnackbarHost(
            hostState = snackbarHostState,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(12.dp)
        )
    }

    if (showAddDialog) {
        AlertDialog(
            modifier = Modifier.imePadding().semantics { testTagsAsResourceId = true },
            properties = DialogProperties(decorFitsSystemWindows = false),
            onDismissRequest = {
                if (!isSaving) {
                    showAddDialog = false
                    showRuleConflict = false
                    conflictingRule = null
                }
            },
            title = {
                Text(if (showRuleConflict) stringResource(R.string.management_confirm_rule_change) else stringResource(R.string.management_add_domain_rule))
            },
            text = {
                if (showRuleConflict) {
                    val existingRule = conflictingRule
                    val existingAction = existingRule?.action?.let {
                        when (it) {
                            DomainRuleAction.BLOCK.name -> stringResource(R.string.management_domain_action_block)
                            DomainRuleAction.ALLOW.name -> stringResource(R.string.management_domain_action_allow)
                            else -> it
                        }
                    }
                    val existingScope = if (existingRule?.includeSubdomains == true) {
                        stringResource(R.string.management_include_subdomains)
                    } else {
                        stringResource(R.string.management_domain_only)
                    }
                    val requestedAction = if (selectedAction == DomainRuleAction.BLOCK) stringResource(R.string.management_domain_action_block) else stringResource(R.string.management_domain_action_allow)
                    val requestedScope = if (includeSubdomains) stringResource(R.string.management_include_subdomains) else stringResource(R.string.management_domain_only)
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (existingRule == null) {
                            Text(stringResource(R.string.management_original_rule_missing))
                        } else {
                            Text(stringResource(R.string.management_existing_rule_conflict, existingRule.domain, existingAction.orEmpty(), existingScope))
                        }
                        Text(stringResource(R.string.management_requested_rule_confirmation, domainInput, requestedAction, requestedScope))
                    }
                } else Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 480.dp)
                        .verticalScroll(dialogScrollState)
                        .testTag("domain_rule_dialog_scroll"),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    OutlinedTextField(
                        value = domainInput,
                        onValueChange = {
                            domainInput = it
                            validationError = null
                        },
                        enabled = !isSaving,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("domain_rule_input"),
                        label = { Text(stringResource(R.string.management_domain_name)) },
                        placeholder = { Text("example.com") },
                        singleLine = true,
                        isError = validationError != null,
                        supportingText = {
                            validationError?.let {
                                Text(it, color = MaterialTheme.colorScheme.error)
                            }
                        },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri)
                    )

                    Text(
                        text = stringResource(R.string.management_domain_action_label),
                        style = MaterialTheme.typography.titleSmall,
                        color = ColorTextPrimary
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .selectableGroup(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        RuleActionChoice(
                            label = stringResource(R.string.management_domain_action_allow),
                            selected = selectedAction == DomainRuleAction.ALLOW,
                            selectedColor = CyberEmerald,
                            enabled = !isSaving,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                selectedAction = DomainRuleAction.ALLOW
                                validationError = null
                            }
                        )
                        RuleActionChoice(
                            label = stringResource(R.string.management_domain_action_block),
                            selected = selectedAction == DomainRuleAction.BLOCK,
                            selectedColor = MaterialTheme.colorScheme.error,
                            enabled = !isSaving,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                selectedAction = DomainRuleAction.BLOCK
                                validationError = null
                            }
                        )
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = 56.dp)
                            .toggleable(
                                value = includeSubdomains,
                                enabled = !isSaving,
                                role = Role.Switch,
                                onValueChange = {
                                    includeSubdomains = it
                                    validationError = null
                                }
                            )
                            .testTag("domain_rule_include_subdomains"),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.management_include_subdomains),
                                style = MaterialTheme.typography.bodyLarge,
                                color = ColorTextPrimary
                            )
                            Text(
                                text = stringResource(R.string.management_subdomains_help),
                                style = MaterialTheme.typography.bodyMedium,
                                color = ColorTextSecondary
                            )
                        }
                        Switch(
                            checked = includeSubdomains,
                            onCheckedChange = null,
                            enabled = !isSaving
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        if (isSaving) return@TextButton
                        isSaving = true
                        validationError = null
                        scope.launch {
                            try {
                                when (
                                    val result = onSaveRule(
                                        domainInput,
                                        selectedAction,
                                        includeSubdomains,
                                        if (showRuleConflict) conflictingRule?.revision else null
                                    )
                                ) {
                                    DomainRuleSaveResult.Saved -> {
                                        showAddDialog = false
                                        showRuleConflict = false
                                        conflictingRule = null
                                        domainInput = ""
                                        includeSubdomains = false
                                        selectedAction = DomainRuleAction.ALLOW
                                    }
                                    is DomainRuleSaveResult.Conflict -> {
                                        conflictingRule = result.existingRule
                                        showRuleConflict = true
                                    }
                                    is DomainRuleSaveResult.ValidationError -> {
                                        validationError = result.message
                                        showRuleConflict = false
                                    }
                                }
                            } catch (exception: CancellationException) {
                                throw exception
                            } catch (exception: Exception) {
                                validationError = localizedResources.getString(
                                    R.string.management_save_rule_failed,
                                    exception.localizedMessage ?: localizedResources.getString(R.string.management_try_again_later)
                                )
                                showRuleConflict = false
                            } finally {
                                isSaving = false
                            }
                        }
                    },
                    enabled = !isSaving,
                    modifier = Modifier.testTag(
                        if (showRuleConflict) "confirm_replace_domain_rule_button"
                        else "save_domain_rule_button"
                    )
                ) {
                    if (isSaving) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(if (showRuleConflict) stringResource(R.string.management_applying_rule) else stringResource(R.string.management_saving_rule))
                    } else {
                        Text(
                            when {
                                !showRuleConflict -> stringResource(R.string.management_save)
                                conflictingRule == null -> stringResource(R.string.management_add_rule)
                                else -> stringResource(R.string.management_replace_rule)
                            }
                        )
                    }
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        if (!isSaving) {
                            if (showRuleConflict) {
                                showRuleConflict = false
                                conflictingRule = null
                                validationError = null
                            } else {
                                showAddDialog = false
                            }
                        }
                    },
                    enabled = !isSaving
                ) {
                    Text(if (showRuleConflict) stringResource(R.string.management_back_to_edit) else stringResource(R.string.management_cancel))
                }
            }
        )
    }

    pendingDeleteRule?.let { rule ->
        AlertDialog(
            modifier = Modifier.imePadding().semantics { testTagsAsResourceId = true },
            properties = DialogProperties(decorFitsSystemWindows = false),
            onDismissRequest = {
                if (!isDeleting) {
                    pendingDeleteRule = null
                    deleteError = null
                }
            },
            title = { Text(stringResource(R.string.management_delete_domain_rule_title)) },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 480.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(stringResource(R.string.management_delete_domain_rule_confirmation, rule.domain))
                    deleteError?.let {
                        Text(
                            text = it,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        if (isDeleting) return@TextButton
                        scope.launch {
                            isDeleting = true
                            deleteError = null
                            try {
                                onDeleteRule(rule)
                                pendingDeleteRule = null
                                snackbarHostState.showSnackbar(localizedResources.getString(R.string.management_domain_rule_deleted))
                            } catch (exception: CancellationException) {
                                throw exception
                            } catch (exception: Exception) {
                                deleteError = localizedResources.getString(
                                    R.string.management_delete_rule_failed,
                                    exception.localizedMessage ?: localizedResources.getString(R.string.management_try_again_later)
                                )
                            } finally {
                                isDeleting = false
                            }
                        }
                    },
                    enabled = !isDeleting
                ) {
                    if (isDeleting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.management_deleting_rule))
                    } else {
                        Text(stringResource(R.string.management_delete_rule))
                    }
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        if (!isDeleting) {
                            pendingDeleteRule = null
                            deleteError = null
                        }
                    },
                    enabled = !isDeleting
                ) {
                    Text(stringResource(R.string.management_cancel))
                }
            }
        )
    }
}

@Composable
private fun RuleActionChoice(
    label: String,
    selected: Boolean,
    selectedColor: Color,
    enabled: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Row(
        modifier = modifier
            .defaultMinSize(minHeight = 48.dp)
            .selectable(
                selected = selected,
                enabled = enabled,
                role = Role.RadioButton,
                onClick = onClick
            )
            .padding(horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RadioButton(
            selected = selected,
            onClick = null,
            enabled = enabled,
            colors = RadioButtonDefaults.colors(selectedColor = selectedColor)
        )
        Text(
            text = label,
            style = MaterialTheme.typography.bodyLarge,
            color = if (selected) selectedColor else ColorTextPrimary
        )
    }
}

private enum class DomainLogFilter { ALL, BLOCKED, ALLOWED }

@Composable
fun LogsTab(
    logs: List<String>,
    blockedEvents: List<DnsDecisionEvent>,
    onClearLogs: () -> Unit,
    onAllowBlockedDomain: suspend (String) -> DomainRuleUndoToken,
    onUndoDomainRule: suspend (DomainRuleUndoToken) -> Boolean,
    userDomainRules: List<UserDomainRuleEntity> = emptyList()
) {
    var showTechnicalLogs by rememberSaveable { mutableStateOf(false) }
    var pendingAllowDomains by remember { mutableStateOf<Set<String>>(emptySet()) }
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val locale = LocalConfiguration.current.locales[0]
    var domainSearchQuery by rememberSaveable { mutableStateOf("") }
    var selectedDomainFilter by rememberSaveable { mutableStateOf(DomainLogFilter.ALL) }
    val clipboard = LocalClipboard.current
    val context = LocalContext.current
    val localizedResources = LocalResources.current
    val searchTerm = domainSearchQuery.trim()
    val filteredEvents = remember(blockedEvents, searchTerm, selectedDomainFilter) {
        blockedEvents.filter { event ->
            (searchTerm.isEmpty() || event.domain.contains(searchTerm, ignoreCase = true)) &&
                (
                    when (selectedDomainFilter) {
                        DomainLogFilter.ALL -> true
                        DomainLogFilter.BLOCKED -> event.decision == DnsDecision.BLOCK
                        DomainLogFilter.ALLOWED -> event.decision == DnsDecision.ALLOW
                    }
                    )
        }
    }
    val ruleMatcher = remember(userDomainRules) {
        UserDomainRuleMatcher(userDomainRules.mapNotNull { rule ->
            val action = when (rule.action) {
                DomainRuleAction.ALLOW.name -> DomainRuleAction.ALLOW
                DomainRuleAction.BLOCK.name -> DomainRuleAction.BLOCK
                else -> return@mapNotNull null
            }
            UserDomainRule(rule.domain, action, rule.includeSubdomains)
        })
    }

    Column(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .testTag(if (showTechnicalLogs) "logs_console" else "blocked_events"),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item(key = "logs_heading") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = stringResource(R.string.management_logs_heading),
                        style = MaterialTheme.typography.titleLarge,
                        color = ColorTextPrimary
                    )
                    if (showTechnicalLogs) {
                        IconButton(
                            onClick = onClearLogs,
                            modifier = Modifier
                                .size(48.dp)
                                .testTag("clear_logs_button")
                        ) {
                            Icon(
                                imageVector = Icons.Default.DeleteSweep,
                                contentDescription = stringResource(R.string.management_clear_technical_logs),
                                tint = ColorTextSecondary
                            )
                        }
                    }
                }
            }

            item(key = "logs_mode") {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .selectableGroup(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    LogModeChoice(
                        label = stringResource(R.string.management_domain_decisions_tab),
                        selected = !showTechnicalLogs,
                        modifier = Modifier.weight(1f),
                        onClick = { showTechnicalLogs = false }
                    )
                    LogModeChoice(
                        label = stringResource(R.string.management_technical_logs_tab),
                        selected = showTechnicalLogs,
                        modifier = Modifier.weight(1f),
                        onClick = { showTechnicalLogs = true }
                    )
                }
            }

            if (showTechnicalLogs) {
                item(key = "technical_logs_description") {
                    Text(
                        text = stringResource(R.string.management_technical_logs_background_summary),
                        style = MaterialTheme.typography.bodyMedium,
                        color = ColorTextSecondary
                    )
                }
                if (logs.isEmpty()) {
                    item(key = "technical_logs_empty") {
                        EmptyMessage(
                            icon = Icons.Default.Code,
                            title = stringResource(R.string.management_no_technical_logs),
                            description = stringResource(R.string.management_no_technical_logs_description)
                        )
                    }
                } else {
                    items(logs) { log ->
                        Text(
                            text = log,
                            color = getLogColor(log),
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 2.dp)
                        )
                    }
                }
            } else {
                item(key = "decision_events_description") {
                    Text(
                        text = stringResource(R.string.management_domain_decisions_description),
                        style = MaterialTheme.typography.bodyMedium,
                        color = ColorTextSecondary
                    )
                }
                item(key = "decision_event_tools") {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = domainSearchQuery,
                            onValueChange = { domainSearchQuery = it },
                            modifier = Modifier.fillMaxWidth().testTag("domain_log_search"),
                            label = { Text(stringResource(R.string.management_domain_search_label)) },
                            placeholder = { Text(stringResource(R.string.management_domain_search_hint)) },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                            trailingIcon = {
                                if (domainSearchQuery.isNotEmpty()) {
                                    IconButton(
                                        onClick = { domainSearchQuery = "" },
                                        modifier = Modifier.size(48.dp).testTag("clear_domain_search")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.Close,
                                            contentDescription = stringResource(R.string.management_clear_domain_search),
                                            tint = ColorTextSecondary
                                        )
                                    }
                                }
                            }
                        )
                        FlowRow(
                            modifier = Modifier.fillMaxWidth().selectableGroup(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            FilterChip(
                                selected = selectedDomainFilter == DomainLogFilter.ALL,
                                onClick = { selectedDomainFilter = DomainLogFilter.ALL },
                                label = { Text(stringResource(R.string.management_filter_all)) },
                                modifier = Modifier.testTag("domain_filter_all")
                            )
                            FilterChip(
                                selected = selectedDomainFilter == DomainLogFilter.BLOCKED,
                                onClick = { selectedDomainFilter = DomainLogFilter.BLOCKED },
                                label = { Text(stringResource(R.string.management_filter_blocked)) },
                                modifier = Modifier.testTag("domain_filter_blocked")
                            )
                            FilterChip(
                                selected = selectedDomainFilter == DomainLogFilter.ALLOWED,
                                onClick = { selectedDomainFilter = DomainLogFilter.ALLOWED },
                                label = { Text(stringResource(R.string.management_filter_allowed)) },
                                modifier = Modifier.testTag("domain_filter_allowed")
                            )
                        }
                    }
                }
                if (blockedEvents.isEmpty()) {
                    item(key = "decision_events_empty") {
                        EmptyMessage(
                            icon = Icons.Default.Search,
                            title = stringResource(R.string.management_no_recent_domain_decisions),
                            description = stringResource(R.string.management_no_recent_domain_decisions_description)
                        )
                    }
                } else if (filteredEvents.isEmpty()) {
                    item(key = "decision_events_no_results") {
                        Column(modifier = Modifier.fillMaxWidth().testTag("domain_log_no_results")) {
                            EmptyMessage(
                                icon = Icons.Default.Search,
                                title = stringResource(R.string.management_no_matching_domain_decisions),
                                description = stringResource(R.string.management_domain_decisions_try_again)
                            )
                        }
                    }
                } else {
                    items(filteredEvents, key = { it.id }) { event ->
                        val isPending = event.domain in pendingAllowDomains
                        val hasAllowRule = ruleMatcher.decisionFor(event.domain) == DomainRuleAction.ALLOW
                        val bringIntoView = remember(event.id) { BringIntoViewRequester() }
                        LaunchedEffect(hasAllowRule, isPending) {
                            if (hasAllowRule && isPending) bringIntoView.bringIntoView()
                        }
                        Card(
                            modifier = Modifier.fillMaxWidth()
                                .testTag("decision_event_" + event.id),
                            colors = CardDefaults.cardColors(
                                containerColor = MaterialTheme.colorScheme.surface
                            )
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
                                        modifier = Modifier.weight(1f).testTag("domain_log_text_" + event.id)
                                    )
                                    IconButton(
                                        onClick = {
                                            scope.launch {
                                                try {
                                                    clipboard.setClipEntry(
                                                        ClipEntry(ClipData.newPlainText(localizedResources.getString(R.string.management_clipboard_full_domain), event.domain))
                                                    )
                                                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                                                        Toast.makeText(context, localizedResources.getString(R.string.management_domain_copied), Toast.LENGTH_SHORT).show()
                                                    }
                                                } catch (exception: CancellationException) {
                                                    throw exception
                                                } catch (exception: Exception) {
                                                    Toast.makeText(context, localizedResources.getString(R.string.management_domain_copy_failed), Toast.LENGTH_SHORT).show()
                                                }
                                            }
                                        },
                                        modifier = Modifier.size(48.dp).testTag("copy_domain_" + event.id)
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
                                        stringResource(R.string.management_filter_blocked)
                                    } else {
                                        stringResource(R.string.management_decision_allowed)
                                    }
                                    val reasonLabel = when (event.reason) {
                                        DnsDecisionReason.USER_RULE -> stringResource(R.string.management_reason_user_rule)
                                        DnsDecisionReason.PROTECTION_LIST -> stringResource(R.string.management_reason_blocklist)
                                    }
                                    val time = java.text.SimpleDateFormat(
                                        "yyyy/MM/dd HH:mm:ss",
                                        locale
                                    ).format(java.util.Date(event.occurredAtMillis))
                                    Text(
                                        text = stringResource(R.string.management_decision_latest_summary, decisionLabel, reasonLabel),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = ColorTextSecondary
                                    )
                                    Text(
                                        text = stringResource(R.string.management_decision_count_summary, time, event.recordCount),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = ColorTextSecondary,
                                        modifier = Modifier.testTag("decision_event_summary_" + event.id)
                                    )
                                }

                                if (event.decision == DnsDecision.BLOCK && hasAllowRule) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth()
                                            .bringIntoViewRequester(bringIntoView),
                                        horizontalArrangement = Arrangement.End
                                    ) {
                                        Text(
                                            text = stringResource(R.string.management_rule_currently_allows),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = CyberEmerald,
                                            modifier = Modifier.testTag("allowed_rule_" + event.id)
                                        )
                                    }
                                } else if (event.decision == DnsDecision.BLOCK) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth()
                                            .bringIntoViewRequester(bringIntoView),
                                        horizontalArrangement = Arrangement.End
                                    ) {
                                        TextButton(
                                            onClick = {
                                                if (event.domain in pendingAllowDomains) return@TextButton
                                                pendingAllowDomains = pendingAllowDomains + event.domain
                                                scope.launch {
                                                    try {
                                                        val token = try {
                                                            onAllowBlockedDomain(event.domain)
                                                        } catch (exception: CancellationException) {
                                                            throw exception
                                                        } catch (exception: Exception) {
                                                            snackbarHostState.showSnackbar(
                                                                localizedResources.getString(
                                                                    R.string.management_allow_rule_failed,
                                                                    exception.localizedMessage ?: localizedResources.getString(R.string.management_try_again_later)
                                                                )
                                                            )
                                                            return@launch
                                                        }

                                                        val result = snackbarHostState.showSnackbar(
                                                            message = localizedResources.getString(R.string.management_exact_domain_allowed, event.domain),
                                                            actionLabel = localizedResources.getString(R.string.management_undo),
                                                            withDismissAction = true
                                                        )
                                                        if (result == SnackbarResult.ActionPerformed) {
                                                            try {
                                                                val restored = onUndoDomainRule(token)
                                                                snackbarHostState.showSnackbar(
                                                                    if (restored) {
                                                                        localizedResources.getString(R.string.management_rule_change_undone)
                                                                    } else {
                                                                        localizedResources.getString(R.string.management_rule_changed_cannot_undo)
                                                                    }
                                                                )
                                                            } catch (exception: CancellationException) {
                                                                throw exception
                                                            } catch (exception: Exception) {
                                                                snackbarHostState.showSnackbar(
                                                                    localizedResources.getString(
                                                                        R.string.management_undo_rule_failed,
                                                                        exception.localizedMessage ?: localizedResources.getString(R.string.management_try_again_later)
                                                                    )
                                                                )
                                                            }
                                                        }
                                                    } finally {
                                                        pendingAllowDomains = pendingAllowDomains - event.domain
                                                    }
                                                }
                                            },
                                            enabled = !isPending,
                                            modifier = Modifier.heightIn(min = 48.dp)
                                                .testTag("allow_blocked_" + event.id)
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
                }
            }
        }

        if (snackbarHostState.currentSnackbarData != null) {
            SnackbarHost(
                hostState = snackbarHostState,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp)
            ) { data ->
                Snackbar(
                    actionOnNewLine = data.visuals.actionLabel != null,
                    action = data.visuals.actionLabel?.let { label ->
                        {
                            TextButton(
                                onClick = { data.performAction() },
                                modifier = Modifier.heightIn(min = 48.dp),
                                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.inversePrimary)
                            ) { Text(label) }
                        }
                    },
                    dismissAction = if (data.visuals.withDismissAction) {
                        {
                            IconButton(onClick = { data.dismiss() }) {
                                Icon(Icons.Default.Close, contentDescription = stringResource(R.string.management_dismiss_notification))
                            }
                        }
                    } else null
                ) {
                    Text(data.visuals.message, maxLines = 3, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}

@Composable
private fun LogModeChoice(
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

@Composable
private fun EmptyMessage(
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

private fun getLogColor(log: String): Color {
    return when {
        log.contains("🛡️") || log.contains("攔截") || log.contains("[Blocked]", ignoreCase = true) -> CyberAmber
        log.contains("✓") || log.contains("成功") || log.contains("Resolved", ignoreCase = true) -> CyberEmeraldGlow
        log.contains("✗") || log.contains("Err", ignoreCase = true) || log.contains("失敗") ||
            log.contains("failed", ignoreCase = true) || log.contains("Could not", ignoreCase = true) -> CyberCrimson
        else -> ColorTextPrimary
    }
}

/**
 * Draws a platform [Drawable] without a per-item `AndroidView`, which keeps LazyColumn scrolling
 * from paying View-interop costs for every visible app icon.
 */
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
