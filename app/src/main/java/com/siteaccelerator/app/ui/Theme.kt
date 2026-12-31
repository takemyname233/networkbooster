package com.siteaccelerator.app.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val LightColors = lightColorScheme(
    primary = Color(0xFF3F4AC7),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE2E5FF),
    onPrimaryContainer = Color(0xFF141A55),
    secondary = Color(0xFF5B607A),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE7E9F4),
    onSecondaryContainer = Color(0xFF1B1F33),
    background = Color(0xFFF6F7FA),
    onBackground = Color(0xFF17181C),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF17181C),
    surfaceVariant = Color(0xFFECEEF5),
    onSurfaceVariant = Color(0xFF454A5A),
    outline = Color(0xFFC5C9D6),
    outlineVariant = Color(0xFFDDE0EA),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFFB9C0FF),
    onPrimary = Color(0xFF141A55),
    primaryContainer = Color(0xFF2A327F),
    onPrimaryContainer = Color(0xFFE2E5FF),
    secondary = Color(0xFFC3C6DD),
    onSecondary = Color(0xFF2C3047),
    secondaryContainer = Color(0xFF434659),
    onSecondaryContainer = Color(0xFFE7E9F4),
    background = Color(0xFF111216),
    onBackground = Color(0xFFE4E5EC),
    surface = Color(0xFF1A1B22),
    onSurface = Color(0xFFE4E5EC),
    surfaceVariant = Color(0xFF272A34),
    onSurfaceVariant = Color(0xFFC5C8D6),
    outline = Color(0xFF8F93A3),
    outlineVariant = Color(0xFF3A3D4A),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6),
)

@Composable
fun SiteAcceleratorTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) DarkColors else LightColors,
        content = content,
    )
}
