package com.siteaccelerator.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.siteaccelerator.app.R
import com.siteaccelerator.app.core.AppRuntime
import com.siteaccelerator.app.data.AddSiteResult
import com.siteaccelerator.app.data.SiteRecord
import com.siteaccelerator.engine.model.MatchScope
import com.siteaccelerator.engine.rule.DomainNormalizer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.URI

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AddSiteScreen(
    runtime: AppRuntime,
    onBack: () -> Unit,
    onSaved: () -> Unit,
    editSite: SiteRecord? = null,
) {
    val context = LocalContext.current
    val coroutineScope = rememberCoroutineScope()
    val isEdit = editSite != null
    var input by rememberSaveable { mutableStateOf(editSite?.host ?: "") }
    var matchScope by rememberSaveable {
        mutableStateOf(editSite?.scope ?: MatchScope.REGISTRABLE_DOMAIN)
    }
    var probeUrl by rememberSaveable { mutableStateOf(editSite?.probeUrl ?: "") }
    var saving by remember { mutableStateOf(false) }
    var errorText by remember { mutableStateOf<String?>(null) }

    val analysis = if (editSite != null) {
        DomainNormalizer.NormalizedInput(editSite.host, editSite.baseDomain)
    } else {
        remember(input) { DomainNormalizer.analyze(input) }
    }
    val inputInvalid = input.isNotBlank() && analysis == null
    val probeInvalid = remember(probeUrl, analysis) {
        probeUrl.isNotBlank() && !isValidProbeUrl(probeUrl, analysis?.registrableDomain)
    }
    val canSave = analysis != null && !probeInvalid && !saving

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        stringResource(
                            if (isEdit) R.string.add_site_edit_title else R.string.add_site_title,
                        ),
                    )
                },
                navigationIcon = {
                    TextButton(onClick = onBack) {
                        Text(stringResource(R.string.common_back))
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                ),
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = stringResource(R.string.add_site_input_label),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedTextField(
                value = input,
                onValueChange = {
                    input = it
                    errorText = null
                },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                enabled = !isEdit,
                placeholder = { Text(stringResource(R.string.add_site_input_hint)) },
                isError = inputInvalid,
            )
            if (inputInvalid) {
                Text(
                    text = stringResource(R.string.add_site_invalid),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }

            if (analysis != null) {
                AppCard {
                    LabelValueRow(
                        label = stringResource(R.string.add_site_preview_host),
                        value = analysis.host,
                    )
                    Spacer(Modifier.height(6.dp))
                    LabelValueRow(
                        label = stringResource(R.string.add_site_preview_domain),
                        value = analysis.registrableDomain ?: "—",
                    )
                }

                Text(
                    text = stringResource(R.string.add_site_scope_label),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                AppCard {
                    ScopeOption(
                        title = stringResource(R.string.site_scope_host),
                        description = stringResource(R.string.add_site_scope_host_desc, analysis.host),
                        selected = matchScope == MatchScope.HOST_ONLY,
                        onSelect = { matchScope = MatchScope.HOST_ONLY },
                    )
                    Spacer(Modifier.height(8.dp))
                    ScopeOption(
                        title = stringResource(R.string.site_scope_domain),
                        description = stringResource(
                            R.string.add_site_scope_domain_desc,
                            analysis.registrableDomain ?: analysis.host,
                        ),
                        selected = matchScope == MatchScope.REGISTRABLE_DOMAIN,
                        onSelect = { matchScope = MatchScope.REGISTRABLE_DOMAIN },
                    )
                }
            }

            Text(
                text = stringResource(R.string.add_site_probe_label),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedTextField(
                value = probeUrl,
                onValueChange = {
                    probeUrl = it
                    errorText = null
                },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                placeholder = { Text("https://") },
                isError = probeInvalid,
                supportingText = {
                    if (probeInvalid) {
                        Text(
                            text = stringResource(R.string.add_site_probe_invalid),
                            color = MaterialTheme.colorScheme.error,
                        )
                    } else {
                        Text(
                            text = stringResource(R.string.add_site_probe_hint),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
            )

            if (!errorText.isNullOrBlank()) {
                Text(
                    text = errorText.orEmpty(),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedButton(
                    onClick = onBack,
                    modifier = Modifier.weight(1f),
                    enabled = !saving,
                ) {
                    Text(stringResource(R.string.add_site_cancel))
                }
                Button(
                    onClick = {
                        val analyzed = analysis ?: return@Button
                        saving = true
                        errorText = null
                        coroutineScope.launch {
                            val editing = editSite
                            if (editing != null) {
                                withContext(Dispatchers.IO) {
                                    runtime.store.updateSite(
                                        id = editing.id,
                                        scope = matchScope,
                                        probeUrl = probeUrl.trim().ifEmpty { null },
                                    )
                                }
                                saving = false
                                onSaved()
                            } else {
                                val result = withContext(Dispatchers.IO) {
                                    runtime.store.addSite(
                                        input = input.trim(),
                                        host = analyzed.host,
                                        baseDomain = analyzed.registrableDomain ?: analyzed.host,
                                        scope = matchScope,
                                        probeUrl = probeUrl.trim().ifEmpty { null },
                                    )
                                }
                                saving = false
                                when (result) {
                                    is AddSiteResult.Added -> onSaved()
                                    AddSiteResult.Duplicate -> {
                                        errorText = context.getString(R.string.add_site_duplicate)
                                    }
                                }
                            }
                        }
                    },
                    enabled = canSave,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(
                        stringResource(
                            if (saving) R.string.common_saving else R.string.add_site_save,
                        ),
                    )
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun ScopeOption(
    title: String,
    description: String,
    selected: Boolean,
    onSelect: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .toggleable(value = selected, role = Role.RadioButton, onValueChange = { if (it) onSelect() })
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null)
        Spacer(Modifier.width(8.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
            )
            CaptionText(description)
        }
    }
}

private fun isValidProbeUrl(raw: String, registrableDomain: String?): Boolean {
    val text = raw.trim()
    if (text.isEmpty()) return true
    if (registrableDomain == null) return false
    return try {
        val uri = URI(text)
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        if (uri.host == null) return false
        val host = DomainNormalizer.normalizeHost(uri.host) ?: return false
        host == registrableDomain || host.endsWith(".$registrableDomain")
    } catch (_: Exception) {
        false
    }
}
