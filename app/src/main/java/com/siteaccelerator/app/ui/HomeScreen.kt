package com.siteaccelerator.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.siteaccelerator.app.R
import com.siteaccelerator.app.core.AppRuntime
import com.siteaccelerator.app.core.NetworkSnapshot
import com.siteaccelerator.app.core.VpnState
import com.siteaccelerator.app.data.FallbackRecord
import com.siteaccelerator.app.data.SiteRecord
import com.siteaccelerator.engine.model.MatchScope
import com.siteaccelerator.engine.model.NetworkKind
import com.siteaccelerator.engine.model.QueryMode

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    runtime: AppRuntime,
    onToggle: (Boolean) -> Unit,
    onAddSite: () -> Unit,
    onSettings: () -> Unit,
    onOpenSite: (String) -> Unit,
) {
    val context = LocalContext.current
    val settings by runtime.settingsStore.state.collectAsStateWithLifecycle()
    val running by VpnState.running.collectAsStateWithLifecycle()
    val lastError by VpnState.lastError.collectAsStateWithLifecycle()
    val sites by runtime.store.sites.collectAsStateWithLifecycle()
    val fallbacks by runtime.store.fallbacks.collectAsStateWithLifecycle()
    val latestMap by runtime.store.latestMeasurements.collectAsStateWithLifecycle()
    val snapshot by runtime.networkMonitor.snapshot.collectAsStateWithLifecycle()
    var fallbackExpanded by rememberSaveable { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.home_title)) },
                actions = {
                    TextButton(onClick = onSettings) {
                        Text(stringResource(R.string.home_settings))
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
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            AppCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(
                                if (running) R.string.home_status_on else R.string.home_status_off,
                            ),
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Spacer(Modifier.height(4.dp))
                        CaptionText(
                            stringResource(
                                if (running) R.string.home_status_sub_on else R.string.home_status_sub_off,
                            ),
                        )
                    }
                    Switch(checked = running, onCheckedChange = onToggle)
                }
                if (!lastError.isNullOrBlank()) {
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = lastError.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                if (!running) {
                    Spacer(Modifier.height(10.dp))
                    CaptionText(stringResource(R.string.home_vpn_notice))
                }
            }

            ModeCard(
                mode = settings.mode,
                onModeChange = { runtime.settingsStore.setMode(it) },
            )

            NetworkCard(snapshot = snapshot)

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                SectionTitle(
                    text = stringResource(R.string.home_sites_title),
                    modifier = Modifier.weight(1f),
                )
                TextButton(onClick = onAddSite) {
                    Text(stringResource(R.string.home_add_site))
                }
            }

            if (sites.isEmpty()) {
                AppCard {
                    Text(
                        text = stringResource(R.string.home_sites_empty),
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.Medium,
                    )
                    Spacer(Modifier.height(4.dp))
                    CaptionText(stringResource(R.string.home_sites_empty_hint))
                }
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (site in sites) {
                        SiteSummaryCard(
                            site = site,
                            latest = latestForHost(latestMap, site.host),
                            onClick = { onOpenSite(site.host) },
                        )
                    }
                }
            }

            FallbackCard(
                fallbacks = fallbacks,
                expanded = fallbackExpanded,
                onToggle = { fallbackExpanded = !fallbackExpanded },
            )
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun ModeCard(mode: QueryMode, onModeChange: (QueryMode) -> Unit) {
    AppCard {
        SectionTitle(stringResource(R.string.home_mode_label))
        Spacer(Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ModeOption(
                text = stringResource(R.string.home_mode_specified),
                selected = mode == QueryMode.SPECIFIED_ONLY,
                onClick = { onModeChange(QueryMode.SPECIFIED_ONLY) },
                modifier = Modifier.weight(1f),
            )
            ModeOption(
                text = stringResource(R.string.home_mode_both),
                selected = mode == QueryMode.SPECIFIED_AND_GLOBAL,
                onClick = { onModeChange(QueryMode.SPECIFIED_AND_GLOBAL) },
                modifier = Modifier.weight(1f),
            )
        }
        Spacer(Modifier.height(10.dp))
        CaptionText(
            stringResource(
                if (mode == QueryMode.SPECIFIED_ONLY) {
                    R.string.home_mode_specified_desc
                } else {
                    R.string.home_mode_both_desc
                },
            ),
        )
    }
}

@Composable
private fun ModeOption(
    text: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        onClick = onClick,
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = if (selected) {
            MaterialTheme.colorScheme.primaryContainer
        } else {
            MaterialTheme.colorScheme.surfaceVariant
        },
        border = BorderStroke(
            width = 1.dp,
            color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant,
        ),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
            color = if (selected) {
                MaterialTheme.colorScheme.onPrimaryContainer
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            textAlign = TextAlign.Center,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 12.dp),
        )
    }
}

@Composable
private fun NetworkCard(snapshot: NetworkSnapshot) {
    val context = LocalContext.current
    AppCard {
        SectionTitle(stringResource(R.string.home_network_label))
        Spacer(Modifier.height(6.dp))
        if (!snapshot.available) {
            Text(
                text = stringResource(R.string.home_network_none),
                style = MaterialTheme.typography.bodyLarge,
            )
        } else {
            Text(
                text = networkKindLabel(context, snapshot.kind),
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
            )
            Spacer(Modifier.height(2.dp))
            val policyText = when {
                snapshot.weak -> stringResource(R.string.network_policy_weak)
                snapshot.kind == NetworkKind.WIFI -> stringResource(R.string.network_policy_wifi)
                else -> stringResource(R.string.network_policy_cellular)
            }
            CaptionText(stringResource(R.string.home_network_policy, policyText))
        }
        if (snapshot.strictPrivateDns) {
            Spacer(Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.home_private_dns_warning),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }
}

@Composable
private fun SiteSummaryCard(
    site: SiteRecord,
    latest: com.siteaccelerator.app.data.MeasurementRecord?,
    onClick: () -> Unit,
) {
    val context = LocalContext.current
    val scopeText = when (site.scope) {
        MatchScope.HOST_ONLY -> stringResource(R.string.site_scope_host_value, site.host)
        MatchScope.REGISTRABLE_DOMAIN -> stringResource(R.string.site_scope_domain_value, site.baseDomain)
    }
    AppCard(modifier = Modifier.clickable(onClick = onClick)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = site.host,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(2.dp))
                CaptionText(stringResource(R.string.site_detail_scope, scopeText))
            }
            CaptionText(stringResource(R.string.home_site_open_detail))
        }
        Spacer(Modifier.height(10.dp))
        if (latest == null) {
            CaptionText(stringResource(R.string.home_no_measurement))
        } else {
            val selectedIp = latest.selectedIp
            if (selectedIp != null) {
                Text(
                    text = stringResource(R.string.home_site_selected_ip, selectedIp),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                )
            }
            Spacer(Modifier.height(2.dp))
            CaptionText(
                stringResource(R.string.home_last_measured, relativeTime(context, latest.measuredAt)),
            )
        }
    }
}

@Composable
private fun FallbackCard(
    fallbacks: List<FallbackRecord>,
    expanded: Boolean,
    onToggle: () -> Unit,
) {
    val context = LocalContext.current
    AppCard {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable(onClick = onToggle)
                .padding(vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = stringResource(R.string.home_fallback_title, fallbacks.size),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f),
            )
            CaptionText(stringResource(if (expanded) R.string.common_collapse else R.string.common_expand))
        }
        if (expanded) {
            Spacer(Modifier.height(10.dp))
            CaptionText(stringResource(R.string.home_fallback_note))
            Spacer(Modifier.height(8.dp))
            if (fallbacks.isEmpty()) {
                CaptionText(stringResource(R.string.home_fallback_empty))
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    for (event in fallbacks.take(20)) {
                        Column {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = event.host,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Medium,
                                    modifier = Modifier.weight(1f),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                CaptionText(relativeTime(context, event.timestamp))
                            }
                            CaptionText(fallbackLevelLabel(context, event.level))
                            if (event.detail.isNotBlank()) {
                                CaptionText(event.detail)
                            }
                        }
                    }
                }
            }
        }
    }
}
