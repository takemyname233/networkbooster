package com.siteaccelerator.app.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.siteaccelerator.app.R
import com.siteaccelerator.app.core.AppRuntime
import com.siteaccelerator.app.core.PreflightReport
import com.siteaccelerator.app.core.VpnPreflight
import com.siteaccelerator.app.core.VpnState
import com.siteaccelerator.app.service.AccelerationVpnService

@Composable
fun AppRoot(runtime: AppRuntime) {
    val settings by runtime.settingsStore.state.collectAsStateWithLifecycle()
    if (!settings.onboardingAccepted) {
        OnboardingScreen(onFinish = { runtime.settingsStore.setOnboardingAccepted() })
        return
    }

    val context = LocalContext.current
    val vpnConsentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            ContextCompat.startForegroundService(context, AccelerationVpnService.startIntent(context))
        } else {
            VpnState.setError(context.getString(R.string.vpn_permission_denied))
        }
    }
    val prepareAndStart: () -> Unit = {
        val prepareIntent = try {
            VpnService.prepare(context)
        } catch (_: Exception) {
            null
        }
        if (prepareIntent != null) {
            vpnConsentLauncher.launch(prepareIntent)
        } else {
            ContextCompat.startForegroundService(context, AccelerationVpnService.startIntent(context))
        }
    }
    val notificationLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) {
        // 无论通知权限是否授予，VPN 服务仍可运行；未授权时系统不会显示常驻通知
        prepareAndStart()
    }
    val startVpnFlow: () -> Unit = {
        val notificationGranted = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
        if (notificationGranted) {
            prepareAndStart()
        } else {
            notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
    var preflightReport by remember { mutableStateOf<PreflightReport?>(null) }
    val onToggle: (Boolean) -> Unit = { enabled ->
        if (enabled) {
            val report = VpnPreflight.inspect(context, runtime.networkMonitor.snapshot.value)
            if (report.hasConflict) {
                preflightReport = report
            } else {
                startVpnFlow()
            }
        } else {
            context.startService(AccelerationVpnService.stopIntent(context))
        }
    }

    var route by rememberSaveable { mutableStateOf("home") }
    var detailHost by rememberSaveable { mutableStateOf<String?>(null) }
    var editHost by rememberSaveable { mutableStateOf<String?>(null) }

    BackHandler(enabled = route != "home") {
        if (route == "edit" && detailHost != null) {
            route = "detail"
        } else {
            if (route == "detail") {
                detailHost = null
            }
            route = "home"
        }
    }

    val sites by runtime.store.sites.collectAsStateWithLifecycle()

    when (route) {
        "add" -> AddSiteScreen(
            runtime = runtime,
            onBack = { route = "home" },
            onSaved = { route = "home" },
        )

        "edit" -> {
            val editSite = sites.firstOrNull { it.host == editHost }
            if (editSite == null) {
                route = "detail"
            } else {
                AddSiteScreen(
                    runtime = runtime,
                    editSite = editSite,
                    onBack = { route = "detail" },
                    onSaved = { route = "detail" },
                )
            }
        }

        "settings" -> SettingsScreen(
            runtime = runtime,
            onBack = { route = "home" },
        )

        "detail" -> {
            val host = detailHost
            if (host == null) {
                route = "home"
            } else {
                SiteDetailScreen(
                    runtime = runtime,
                    host = host,
                    onBack = {
                        detailHost = null
                        route = "home"
                    },
                    onEdit = { siteHost ->
                        editHost = siteHost
                        route = "edit"
                    },
                )
            }
        }

        else -> HomeScreen(
            runtime = runtime,
            onToggle = onToggle,
            onAddSite = { route = "add" },
            onSettings = { route = "settings" },
            onOpenSite = { host ->
                detailHost = host
                route = "detail"
            },
        )
    }

    preflightReport?.let { report ->
        PreflightDialog(
            report = report,
            onDismiss = { preflightReport = null },
            onContinue = {
                preflightReport = null
                startVpnFlow()
            },
        )
    }
}

@Composable
private fun PreflightDialog(
    report: PreflightReport,
    onDismiss: () -> Unit,
    onContinue: () -> Unit,
) {
    val otherVpnText = stringResource(R.string.preflight_other_vpn)
    val lockdownText = stringResource(R.string.preflight_lockdown)
    val alwaysOnText = stringResource(R.string.preflight_always_on)
    val privateDnsName = report.privateDnsServerName ?: stringResource(R.string.common_na)
    val privateDnsText = stringResource(R.string.preflight_private_dns, privateDnsName)
    val warnings = buildList {
        if (report.otherVpnActive) add(otherVpnText)
        if (report.alwaysOnLockdown) {
            add(lockdownText)
        } else if (report.alwaysOnVpnConfigured) {
            add(alwaysOnText)
        }
        if (report.strictPrivateDns) add(privateDnsText)
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.preflight_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (warning in warnings) {
                    Text(
                        text = "· $warning",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onContinue) {
                Text(stringResource(R.string.preflight_continue))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.preflight_cancel))
            }
        },
    )
}
