package com.siteaccelerator.app.core

import android.content.Context
import com.siteaccelerator.app.data.LocalStore
import com.siteaccelerator.app.engine.QueryOrchestrator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/**
 * 纯本地运行时：无账号、无云端配置、无统计 SDK。
 * 所有测量、优选缓存与回退记录保存在应用私有数据库。
 */
class AppRuntime(context: Context) {
    val appContext: Context = context.applicationContext
    val settingsStore = SettingsStore(appContext)
    val store = LocalStore(appContext)
    val networkMonitor = NetworkMonitor(appContext)
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val orchestrator = QueryOrchestrator(
        store = store,
        settingsStore = settingsStore,
        networkMonitor = networkMonitor,
        scope = scope,
    )
}
