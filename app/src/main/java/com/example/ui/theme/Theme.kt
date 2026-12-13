package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val NfcXDarkColorScheme = darkColorScheme(
    primary = ElectricCyan,
    onPrimary = GraphiteCanvas,
    primaryContainer = CyanContainerDark,
    onPrimaryContainer = OnCyanContainer,
    secondary = PrecisionBlue,
    onSecondary = InkPrimary,
    secondaryContainer = BlueContainerDark,
    onSecondaryContainer = OnBlueContainer,
    tertiary = EmeraldStatus,
    onTertiary = GraphiteCanvas,
    tertiaryContainer = EmeraldContainerDark,
    onTertiaryContainer = OnEmeraldContainer,
    error = CrimsonAlert,
    onError = InkPrimary,
    errorContainer = CrimsonContainerDark,
    onErrorContainer = OnCrimsonContainer,
    background = GraphiteCanvas,
    onBackground = InkPrimary,
    surface = GraphiteSurface,
    onSurface = InkPrimary,
    surfaceVariant = GraphiteCard,
    onSurfaceVariant = InkSecondary,
    surfaceContainerLowest = GraphiteCanvas,
    surfaceContainerLow = GraphiteSurface,
    surfaceContainer = GraphiteCard,
    surfaceContainerHigh = GraphiteCardElevated,
    surfaceContainerHighest = GraphiteCardHighest,
    outline = OutlineGraphite,
    outlineVariant = GridLineSubtle
)

val NfcXShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(24.dp)
)

@Composable
fun NfcXAdvancedTheme(
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = NfcXDarkColorScheme,
        typography = Typography,
        shapes = NfcXShapes,
        content = content
    )
}
