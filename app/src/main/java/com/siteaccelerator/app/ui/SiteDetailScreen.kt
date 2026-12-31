package com.siteaccelerator.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.siteaccelerator.app.R
import com.siteaccelerator.app.core.AppRuntime
import com.siteaccelerator.app.data.MeasurementRecord
import com.siteaccelerator.app.engine.RemeasureMessage
import com.siteaccelerator.engine.model.MatchScope
import com.siteaccelerator.engine.model.ProbeResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SiteDetailScreen(
    runtime: AppRuntime,
    host: String,
    onBack: () -> Unit,
    onEdit: (String) -> Unit,
) {
    val context = LocalContext.current
    val coroutineScope = rememberCoroutineScope()
    val sites by runtime.store.sites.collectAsStateWithLifecycle()
    val latestMap by runtime.store.latestMeasurements.collectAsStateWithLifecycle()
    val rule = sites.firstOrNull { it.host == host } ?: sites.firstOrNull { it.toRule().matches(host) }
    val latest = latestForHost(latestMap, host)
    var retesting by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var messageIsError by remember { mutableStateOf(false) }
    var showDeleteDialog by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.site_detail_title)) },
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
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            AppCard {
                Text(
                    text = host,
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(10.dp))
                val scopeText = when (rule?.scope) {
                    MatchScope.HOST_ONLY -> stringResource(R.string.site_scope_host_value, rule.host)
                    MatchScope.REGISTRABLE_DOMAIN -> stringResource(
                        R.string.site_scope_domain_value,
                        rule.baseDomain,
                    )
                    null -> stringResource(R.string.site_scope_host_value, host)
                }
                LabelValueRow(
                    label = stringResource(R.string.add_site_scope_label),
                    value = scopeText,
                )
                Spacer(Modifier.height(6.dp))
                LabelValueRow(
                    label = stringResource(R.string.add_site_probe_label),
                    value = rule?.probeUrl ?: stringResource(R.string.site_detail_probe_auto),
                )
                if (latest != null && latest.originalIps.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    LabelValueRow(
                        label = stringResource(R.string.site_detail_original_ips),
                        value = latest.originalIps.joinToString("  "),
                    )
                }
            }

            AppCard {
                val selectedIp = latest?.selectedIp
                when {
                    latest == null -> {
                        CaptionText(stringResource(R.string.site_status_no_data))
                    }

                    selectedIp == null -> {
                        CaptionText(stringResource(R.string.site_detail_no_selection))
                        Spacer(Modifier.height(4.dp))
                        CaptionText(
                            stringResource(R.string.site_status_measured_at, relativeTime(context, latest.measuredAt)),
                        )
                    }

                    else -> {
                        CaptionText(stringResource(R.string.site_status_selected))
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = selectedIp,
                            style = MaterialTheme.typography.titleLarge,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.primary,
                        )
                        Spacer(Modifier.height(6.dp))
                        val scoreText = latest.candidates.firstOrNull { it.candidate.ip == selectedIp }?.score
                            ?.let { stringResource(R.string.site_detail_selected_score, it) }
                            ?: stringResource(R.string.common_na)
                        CaptionText(
                            stringResource(
                                R.string.site_detail_selected_meta,
                                scoreText,
                                relativeTime(context, latest.measuredAt),
                            ),
                        )
                    }
                }
                if (latest != null) {
                    Spacer(Modifier.height(8.dp))
                    CaptionText(
                        stringResource(
                            R.string.site_detail_measure_meta,
                            relativeTime(context, latest.measuredAt),
                            policyLabel(context, latest.policyPreset),
                            shortFingerprint(latest.fingerprintKey),
                        ),
                    )
                }
            }

            Button(
                onClick = {
                    if (retesting) return@Button
                    retesting = true
                    message = null
                    messageIsError = false
                    coroutineScope.launch {
                        val result = withContext(Dispatchers.IO) {
                            runCatching { runtime.orchestrator.remeasure(host) }.getOrNull()
                        }
                        retesting = false
                        if (result == null) {
                            message = context.getString(R.string.remeasure_all_failed)
                            messageIsError = true
                        } else {
                            messageIsError = !result.success
                            message = context.getString(
                                when (result.message) {
                                    RemeasureMessage.DONE -> R.string.remeasure_done
                                    RemeasureMessage.NO_NETWORK -> R.string.remeasure_no_network
                                    RemeasureMessage.UPSTREAM_FAILED -> R.string.remeasure_upstream_failed
                                    RemeasureMessage.NO_CANDIDATES -> R.string.remeasure_no_candidates
                                    RemeasureMessage.ALL_FAILED -> R.string.remeasure_all_failed
                                },
                            )
                        }
                    }
                },
                enabled = !retesting,
                modifier = Modifier.fillMaxWidth(),
            ) {
                if (retesting) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary,
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(stringResource(R.string.site_detail_retesting))
                } else {
                    Text(stringResource(R.string.site_detail_retest))
                }
            }
            if (!message.isNullOrBlank()) {
                Text(
                    text = message.orEmpty(),
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (messageIsError) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.primary
                    },
                )
            }

            SectionTitle(stringResource(R.string.site_detail_candidates))
            if (latest == null || latest.candidates.isEmpty()) {
                CaptionText(stringResource(R.string.site_detail_empty))
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (candidate in latest.candidates) {
                        CandidateCard(candidate)
                    }
                }
            }

            TextButton(
                onClick = { onEdit(host) },
                enabled = rule != null && !retesting,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.site_detail_edit))
            }
            TextButton(
                onClick = { showDeleteDialog = true },
                enabled = rule != null && !retesting,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = stringResource(R.string.site_detail_delete),
                    color = MaterialTheme.colorScheme.error,
                )
            }
            Spacer(Modifier.height(24.dp))
        }
    }

    if (showDeleteDialog) {
        AlertDialog(
            onDismissRequest = { showDeleteDialog = false },
            title = { Text(stringResource(R.string.site_detail_delete_confirm_title)) },
            text = { Text(stringResource(R.string.site_detail_delete_confirm_text)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        showDeleteDialog = false
                        val id = rule?.id
                        if (id != null) {
                            coroutineScope.launch {
                                withContext(Dispatchers.IO) { runtime.store.deleteSite(id) }
                                onBack()
                            }
                        }
                    },
                ) {
                    Text(
                        text = stringResource(R.string.common_confirm),
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteDialog = false }) {
                    Text(stringResource(R.string.common_cancel))
                }
            },
        )
    }
}

@Composable
private fun CandidateCard(candidate: ProbeResult) {
    AppCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = candidate.candidate.ip,
                style = MaterialTheme.typography.bodyLarge,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            CandidateStatusBadge(candidate)
        }
        Spacer(Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            MetricCell(
                label = stringResource(R.string.candidate_col_rtt),
                value = formatMs(candidate.rttMedianMs),
                modifier = Modifier.weight(1f),
            )
            MetricCell(
                label = stringResource(R.string.candidate_col_jitter),
                value = formatMs(candidate.jitterMs),
                modifier = Modifier.weight(1f),
            )
            MetricCell(
                label = stringResource(R.string.candidate_col_tls),
                value = formatMs(candidate.tlsMs),
                modifier = Modifier.weight(1f),
            )
        }
        Spacer(Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            MetricCell(
                label = stringResource(R.string.candidate_col_throughput),
                value = formatThroughput(candidate.throughputBps, candidate.download != null),
                modifier = Modifier.weight(1f),
            )
            MetricCell(
                label = stringResource(R.string.candidate_col_score),
                value = formatScore(candidate.score),
                modifier = Modifier.weight(1f),
            )
            val quic = candidate.quic
            val quicValue = when {
                quic == null -> stringResource(R.string.candidate_quic_untested)
                quic.reachable -> formatMs(quic.rttMs)
                else -> stringResource(R.string.candidate_quic_unreachable)
            }
            MetricCell(
                label = stringResource(R.string.candidate_col_quic),
                value = quicValue,
                modifier = Modifier.weight(1f),
            )
        }
        val download = candidate.download
        if (!candidate.gatePassed) {
            Spacer(Modifier.height(8.dp))
            CaptionText(
                text = candidate.gateReason ?: stringResource(R.string.candidate_status_failed),
                modifier = Modifier,
            )
        } else if (download != null && !download.success) {
            Spacer(Modifier.height(8.dp))
            val detail = download.error?.takeIf { it.isNotBlank() }
            CaptionText(
                text = stringResource(R.string.candidate_download_failed) +
                    if (detail != null) "：$detail" else "",
            )
        }
    }
}
