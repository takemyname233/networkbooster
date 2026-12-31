package com.siteaccelerator.app.core

import android.content.Context
import com.siteaccelerator.engine.model.QueryMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class AppSettings(
    val onboardingAccepted: Boolean = false,
    val mode: QueryMode = QueryMode.SPECIFIED_ONLY,
    val cellularDownloadEnabled: Boolean = true,
    val savingsMode: Boolean = false,
)

class SettingsStore(context: Context) {
    private val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
    private val _state = MutableStateFlow(read())
    val state: StateFlow<AppSettings> = _state.asStateFlow()

    private fun read(): AppSettings {
        val modeName = prefs.getString(KEY_MODE, QueryMode.SPECIFIED_ONLY.name)
        val mode = runCatching { QueryMode.valueOf(modeName ?: QueryMode.SPECIFIED_ONLY.name) }
            .getOrDefault(QueryMode.SPECIFIED_ONLY)
        return AppSettings(
            onboardingAccepted = prefs.getBoolean(KEY_ONBOARDING, false),
            mode = mode,
            cellularDownloadEnabled = prefs.getBoolean(KEY_CELLULAR_DOWNLOAD, true),
            savingsMode = prefs.getBoolean(KEY_SAVINGS, false),
        )
    }

    @Synchronized
    fun update(transform: (AppSettings) -> AppSettings) {
        val current = _state.value
        val next = transform(current)
        if (next == current) return
        _state.value = next
        prefs.edit()
            .putBoolean(KEY_ONBOARDING, next.onboardingAccepted)
            .putString(KEY_MODE, next.mode.name)
            .putBoolean(KEY_CELLULAR_DOWNLOAD, next.cellularDownloadEnabled)
            .putBoolean(KEY_SAVINGS, next.savingsMode)
            .apply()
    }

    fun setOnboardingAccepted() = update { it.copy(onboardingAccepted = true) }
    fun setMode(mode: QueryMode) = update { it.copy(mode = mode) }
    fun setCellularDownloadEnabled(enabled: Boolean) = update { it.copy(cellularDownloadEnabled = enabled) }
    fun setSavingsMode(enabled: Boolean) = update { it.copy(savingsMode = enabled) }

    private companion object {
        const val KEY_ONBOARDING = "onboarding_accepted"
        const val KEY_MODE = "mode"
        const val KEY_CELLULAR_DOWNLOAD = "cellular_download_enabled"
        const val KEY_SAVINGS = "savings_mode"
    }
}
