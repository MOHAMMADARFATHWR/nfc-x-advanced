package com.example.nfcx.ui.navigation

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Explore
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Nfc
import androidx.compose.material.icons.filled.Science
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Explore
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.Nfc
import androidx.compose.material.icons.outlined.Science
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Usb
import androidx.compose.ui.graphics.vector.ImageVector
import kotlinx.serialization.Serializable

@Serializable
sealed interface NfcXRoute {
    @Serializable data object Dashboard : NfcXRoute
    @Serializable data object Scanner : NfcXRoute
    @Serializable data object TagExplorer : NfcXRoute
    @Serializable data object MemoryStudio : NfcXRoute
    @Serializable data object SecurityAnalyzer : NfcXRoute
    @Serializable data object RecoveryAssistant : NfcXRoute
    @Serializable data object HardwareLab : NfcXRoute
    @Serializable data object ProtocolLab : NfcXRoute
    @Serializable data object History : NfcXRoute
    @Serializable data object Settings : NfcXRoute
}

enum class NfcXDestination(
    val route: NfcXRoute,
    val routeId: String,
    val label: String,
    val shortLabel: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
) {
    DASHBOARD(
        NfcXRoute.Dashboard, "dashboard", "Dashboard", "Home",
        Icons.Filled.Dashboard, Icons.Outlined.Dashboard
    ),
    SCANNER(
        NfcXRoute.Scanner, "scanner", "Scanner", "Scan",
        Icons.Filled.Nfc, Icons.Outlined.Nfc
    ),
    TAG_EXPLORER(
        NfcXRoute.TagExplorer, "tag_explorer", "Tag Explorer", "Explorer",
        Icons.Filled.Explore, Icons.Outlined.Explore
    ),
    MEMORY_STUDIO(
        NfcXRoute.MemoryStudio, "memory_studio", "Memory Studio", "Memory",
        Icons.Filled.Memory, Icons.Outlined.Memory
    ),
    SECURITY_ANALYZER(
        NfcXRoute.SecurityAnalyzer, "security_analyzer", "Security Analyzer", "Security",
        Icons.Filled.Security, Icons.Outlined.Security
    ),
    RECOVERY_ASSISTANT(
        NfcXRoute.RecoveryAssistant, "recovery_assistant", "Recovery Assistant", "Recovery",
        Icons.Filled.Build, Icons.Outlined.Build
    ),
    HARDWARE_LAB(
        NfcXRoute.HardwareLab, "hardware_lab", "Hardware Lab", "Hardware",
        Icons.Filled.Usb, Icons.Outlined.Usb
    ),
    PROTOCOL_LAB(
        NfcXRoute.ProtocolLab, "protocol_lab", "Protocol Lab", "Protocol",
        Icons.Filled.Science, Icons.Outlined.Science
    ),
    HISTORY(
        NfcXRoute.History, "history", "History", "History",
        Icons.Filled.History, Icons.Outlined.History
    ),
    SETTINGS(
        NfcXRoute.Settings, "settings", "Settings", "Settings",
        Icons.Filled.Settings, Icons.Outlined.Settings
    );

    companion object {
        val bottomBarDestinations: List<NfcXDestination> = listOf(
            SCANNER,
            TAG_EXPLORER,
            MEMORY_STUDIO,
            SECURITY_ANALYZER,
            DASHBOARD
        )
    }
}
