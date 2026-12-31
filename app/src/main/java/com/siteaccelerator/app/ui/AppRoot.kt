package com.siteaccelerator.app.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.siteaccelerator.app.R
import com.siteaccelerator.app.core.AppRuntime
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
    val onToggle: (Boolean) -> Unit = { enabled ->
        if (enabled) {
            val notificationGranted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (notificationGranted) {
                prepareAndStart()
            } else {
                notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        } else {
            context.startService(AccelerationVpnService.stopIntent(context))
        }
    }

    var route by rememberSaveable { mutableStateOf("home") }
    var detailHost by rememberSaveable { mutableStateOf<String?>(null) }

    BackHandler(enabled = route != "home") {
        if (route == "detail") {
            detailHost = null
        }
        route = "home"
    }

    when (route) {
        "add" -> AddSiteScreen(
            runtime = runtime,
            onBack = { route = "home" },
            onSaved = { route = "home" },
        )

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
}
