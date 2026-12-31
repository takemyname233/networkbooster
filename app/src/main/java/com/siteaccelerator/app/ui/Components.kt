package com.siteaccelerator.app.ui

import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.siteaccelerator.app.R
import com.siteaccelerator.engine.model.AddressFamily
import com.siteaccelerator.engine.model.FallbackLevel
import com.siteaccelerator.engine.model.NetworkKind
import com.siteaccelerator.engine.model.NetworkPolicyPreset
import com.siteaccelerator.engine.model.ProbeResult
import java.util.Locale

@Composable
fun AppCard(
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(modifier = Modifier.padding(16.dp), content = content)
    }
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.SemiBold,
        color = MaterialTheme.colorScheme.onBackground,
        modifier = modifier,
    )
}

@Composable
fun CaptionText(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier,
    )
}

@Composable
fun MetricCell(label: String, value: String, modifier: Modifier = Modifier) {
    Column(modifier = modifier) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = FontFamily.Monospace,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
fun LabelValueRow(label: String, value: String, modifier: Modifier = Modifier) {
    Row(modifier = modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(88.dp),
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
fun SettingToggleRow(
    title: String,
    description: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f),
            )
            Switch(checked = checked, onCheckedChange = onCheckedChange)
        }
        Spacer(Modifier.width(4.dp))
        CaptionText(description)
    }
}

@Composable
fun CandidateStatusBadge(candidate: ProbeResult) {
    val text = when {
        candidate.selected -> stringRes(R.string.candidate_selected)
        !candidate.gatePassed -> stringRes(R.string.candidate_status_failed)
        candidate.score != null -> stringRes(R.string.candidate_status_ok)
        else -> stringRes(R.string.candidate_status_not_scored)
    }
    val color = when {
        candidate.selected -> MaterialTheme.colorScheme.primary
        !candidate.gatePassed -> MaterialTheme.colorScheme.error
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Text(
        text = text,
        style = MaterialTheme.typography.labelMedium,
        color = color,
        fontWeight = if (candidate.selected) FontWeight.SemiBold else FontWeight.Normal,
    )
}

@Composable
private fun stringRes(id: Int): String = androidx.compose.ui.res.stringResource(id)

fun formatMs(value: Double?): String {
    if (value == null || value.isNaN() || value.isInfinite()) return "—"
    return if (value >= 100.0) {
        String.format(Locale.US, "%.0f ms", value)
    } else {
        String.format(Locale.US, "%.1f ms", value)
    }
}

fun formatThroughput(bps: Double?, hasDownload: Boolean): String {
    if (bps == null || bps <= 0.0) {
        return if (hasDownload) "失败" else "未测"
    }
    val kb = bps / 1024.0
    return if (kb >= 1024.0) {
        String.format(Locale.US, "%.1f MB/s", kb / 1024.0)
    } else {
        String.format(Locale.US, "%.0f KB/s", kb)
    }
}

fun formatScore(score: Int?): String = score?.toString() ?: "—"

fun formatIp(ip: String): String = ip

fun networkKindLabel(context: Context, kind: NetworkKind): String {
    return when (kind) {
        NetworkKind.WIFI -> context.getString(R.string.home_network_wifi)
        NetworkKind.CELLULAR -> context.getString(R.string.home_network_cellular)
        NetworkKind.OTHER -> context.getString(R.string.home_network_other)
    }
}

fun policyLabel(context: Context, preset: NetworkPolicyPreset?): String {
    return when (preset) {
        NetworkPolicyPreset.WIFI_STANDARD -> context.getString(R.string.network_policy_wifi)
        NetworkPolicyPreset.CELLULAR_STANDARD -> context.getString(R.string.network_policy_cellular)
        NetworkPolicyPreset.WEAK -> context.getString(R.string.network_policy_weak)
        null -> context.getString(R.string.common_na)
    }
}

fun fallbackLevelLabel(context: Context, level: FallbackLevel): String {
    return when (level) {
        FallbackLevel.PROBE_TIMEOUT -> context.getString(R.string.fallback_level_timeout)
        FallbackLevel.ALL_CANDIDATES_FAILED -> context.getString(R.string.fallback_level_all_failed)
        FallbackLevel.UPSTREAM_FAILED -> context.getString(R.string.fallback_level_upstream)
        FallbackLevel.ENGINE_ERROR -> context.getString(R.string.fallback_level_engine)
    }
}

fun relativeTime(context: Context, timestampMs: Long): String {
    if (timestampMs <= 0L) return context.getString(R.string.time_never)
    val diff = System.currentTimeMillis() - timestampMs
    return when {
        diff < 60_000L -> context.getString(R.string.time_just_now)
        diff < 3_600_000L -> context.getString(R.string.time_minutes_ago, (diff / 60_000L).toInt())
        diff < 86_400_000L -> context.getString(R.string.time_hours_ago, (diff / 3_600_000L).toInt())
        else -> context.getString(R.string.time_days_ago, (diff / 86_400_000L).toInt())
    }
}

fun familyLabel(family: AddressFamily): String = family.label

fun latestForHost(
    map: Map<String, com.siteaccelerator.app.data.MeasurementRecord>,
    host: String,
): com.siteaccelerator.app.data.MeasurementRecord? {
    return map["$host|${AddressFamily.IPV4.name}"] ?: map["$host|${AddressFamily.IPV6.name}"]
}

fun shortFingerprint(key: String): String {
    if (key.length <= 22) return key
    return key.take(22) + "…"
}
