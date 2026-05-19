package com.badruddin.fypcybershield.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/**
 * CyberShield always uses a forced dark theme — dynamic colour and
 * system-light mode are intentionally disabled for the security aesthetic.
 */
private val CyberDarkColorScheme = darkColorScheme(
    // Primary = cyan (scan button, highlights)
    primary              = CyberCyan,
    onPrimary            = CyberBlack,
    primaryContainer     = CyberCyanDim,
    onPrimaryContainer   = CyberTextPrimary,

    // Secondary = green (secure state)
    secondary            = CyberGreen,
    onSecondary          = CyberBlack,
    secondaryContainer   = CyberGreenDim,
    onSecondaryContainer = CyberTextPrimary,

    // Tertiary = amber (medium severity)
    tertiary             = CyberAmber,
    onTertiary           = CyberBlack,
    tertiaryContainer    = Color(0xFF4A3000),
    onTertiaryContainer  = CyberTextPrimary,

    // Backgrounds & surfaces
    background           = CyberBackground,
    onBackground         = CyberTextPrimary,
    surface              = CyberSurface,
    onSurface            = CyberTextPrimary,
    surfaceVariant       = CyberSurfaceVariant,
    onSurfaceVariant     = CyberTextSecondary,

    // Error = red (threats found, critical severity)
    error                = CyberRed,
    onError              = CyberTextPrimary,
    errorContainer       = CyberRedDim,
    onErrorContainer     = CyberTextPrimary,

    outline              = CyberBorder,
    outlineVariant       = CyberBorder.copy(alpha = 0.5f),
    scrim                = CyberBlack.copy(alpha = 0.8f),
)

@Composable
fun FYPCyberShieldTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = CyberDarkColorScheme,
        typography  = Typography,
        content     = content
    )
}
