package com.example.nfcx.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Analytics
import androidx.compose.material.icons.filled.CloudOff
import androidx.compose.material.icons.filled.EnhancedEncryption
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.BuildConfig
import com.example.nfcx.ui.components.CyberPanel
import com.example.nfcx.ui.components.KeyValueTelemetryRow
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.viewmodel.NfcXUiState

@Composable
fun SettingsScreen(
    uiState: NfcXUiState,
    onToggleReadOnly: (Boolean) -> Unit,
    onToggleEncryptHistory: (Boolean) -> Unit,
    onToggleMaskUid: (Boolean) -> Unit,
    onToggleAutoSave: (Boolean) -> Unit,
    onSelectRetentionDays: (Int) -> Unit,
    onToggleDevSim: (Boolean) -> Unit,
    onRunRetentionCleanup: () -> Unit,
    onToggleLocalTelemetry: (Boolean) -> Unit = {},
    onExportLocalTelemetry: () -> Unit = {},
    onClearLocalTelemetry: () -> Unit = {}
) {
    val settings = uiState.settings
    val telemetry = uiState.telemetrySummary

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("settings_screen"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Scanning & Safety Policy
        item {
            CyberPanel(
                title = "Safety & Scanning Policy",
                subtitle = "Authorized-only mode • Hardware write gating",
                icon = Icons.Default.Shield
            ) {
                SettingSwitchRow(
                    title = "Read-Only Safe Mode (Default)",
                    subtitle = "Blocks all tag writes, formats, and lock bits until explicitly unlocked.",
                    checked = settings.readOnlySafeMode,
                    testTag = "setting_readonly_switch",
                    onCheckedChange = onToggleReadOnly
                )
                Spacer(Modifier.height(10.dp))
                SettingSwitchRow(
                    title = "Auto-Save Scans to Local History",
                    subtitle = "Automatically persist diagnostic reports in local Room storage.",
                    checked = settings.autoSaveScans,
                    testTag = "setting_autosave_switch",
                    onCheckedChange = onToggleAutoSave
                )
                Spacer(Modifier.height(10.dp))
                SettingSwitchRow(
                    title = "Developer Simulation Lab",
                    subtitle = "Show clearly badged synthetic NFC tag profiles for testing without physical tags.",
                    checked = settings.developerSimulationEnabled,
                    testTag = "setting_devsim_switch",
                    onCheckedChange = onToggleDevSim
                )
            }
        }

        // 2. Local-First Diagnostics Telemetry & Offline Crash Log (Opt-In, Zero Network)
        item {
            CyberPanel(
                title = "Local-First Diagnostics & Crash Log",
                subtitle = "Opt-in on-device Room metrics • Never transmitted over network",
                icon = Icons.Default.Analytics,
                accentColor = MaterialTheme.colorScheme.primary,
                trailing = {
                    StatusPill(
                        label = if (settings.localTelemetryEnabled) "OPTED IN" else "OFF",
                        color = if (settings.localTelemetryEnabled) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.outline
                    )
                }
            ) {
                SettingSwitchRow(
                    title = "Record Local Operational Metrics (Opt-In)",
                    subtitle = "Logs non-identifying tag family counts, confidence tiers, write outcomes, and reader probes locally in Room. Zero UIDs or payloads.",
                    checked = settings.localTelemetryEnabled,
                    testTag = "setting_local_telemetry_switch",
                    onCheckedChange = onToggleLocalTelemetry
                )
                Spacer(Modifier.height(10.dp))
                val topFamily = telemetry.tagFamilyDistribution.entries.firstOrNull()?.let { "${it.key} (${it.value})" } ?: "None yet"
                val topConfidence = telemetry.confidenceDistribution.entries.firstOrNull()?.let { "${it.key} (${it.value})" } ?: "None yet"
                KeyValueTelemetryRow("Recorded Scans (Live / Sim)", "${telemetry.liveHardwareScans} / ${telemetry.simulatedScans}", monoValue = true)
                KeyValueTelemetryRow("Avg RF Scan Latency", "${telemetry.averageScanLatencyMs} ms", monoValue = true)
                KeyValueTelemetryRow("Top Tag Family", topFamily)
                KeyValueTelemetryRow("Top Confidence Tier", topConfidence)
                KeyValueTelemetryRow(
                    "Writes (OK / Partial / Fail)",
                    "${telemetry.writeCompleteSuccess} / ${telemetry.writePartialConfig} / ${telemetry.writeFailed}",
                    monoValue = true
                )
                KeyValueTelemetryRow(
                    "Ext. Reader Probes (OK / Total)",
                    "${telemetry.readerProbeSucceeded} / ${telemetry.readerProbeTotal}",
                    monoValue = true
                )
                KeyValueTelemetryRow(
                    "Local Crash Logs / Crash-Free",
                    "${telemetry.localCrashCount} log(s) • ${telemetry.crashFreeSessionPercent}%",
                    monoValue = true
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onExportLocalTelemetry,
                        modifier = Modifier.weight(1f).testTag("setting_export_telemetry_btn")
                    ) {
                        Text("Export JSON")
                    }
                    OutlinedButton(
                        onClick = onClearLocalTelemetry,
                        modifier = Modifier.weight(1f).testTag("setting_clear_telemetry_btn")
                    ) {
                        Text("Clear Logs")
                    }
                }
            }
        }

        // 3. Encryption & Export Privacy
        item {
            CyberPanel(
                title = "Android Keystore & Export Privacy",
                subtitle = "Hardware-backed local encryption and report sanitization",
                icon = Icons.Default.EnhancedEncryption,
                accentColor = MaterialTheme.colorScheme.tertiary,
                trailing = {
                    StatusPill(
                        label = if (uiState.keystoreHardwareBacked) "KEYSTORE ACTIVE" else "LOCAL AES",
                        color = MaterialTheme.colorScheme.tertiary
                    )
                }
            ) {
                SettingSwitchRow(
                    title = "Encrypt Local Scan History (AES-256-GCM)",
                    subtitle = "Uses Android Keystore with unique 96-bit IVs per scan report.",
                    checked = settings.encryptLocalHistory,
                    testTag = "setting_encrypt_switch",
                    onCheckedChange = onToggleEncryptHistory
                )
                Spacer(Modifier.height(10.dp))
                SettingSwitchRow(
                    title = "Mask Tag UIDs in Exported Reports",
                    subtitle = "Redacts middle UID bytes (e.g., 04:XX:XX:XX:80) in JSON, CSV, and PDF exports.",
                    checked = settings.maskUidInExports,
                    testTag = "setting_maskuid_switch",
                    onCheckedChange = onToggleMaskUid
                )
            }
        }

        // 4. WorkManager History Retention
        item {
            CyberPanel(
                title = "Offline Retention Schedule (WorkManager)",
                subtitle = "Automatically purges expired diagnostic records locally",
                icon = Icons.Default.Schedule,
                accentColor = MaterialTheme.colorScheme.secondary
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(7, 30, 90).forEach { days ->
                        FilterChip(
                            selected = settings.historyRetentionDays == days,
                            onClick = { onSelectRetentionDays(days) },
                            label = { Text("$days Days") },
                            modifier = Modifier.testTag("setting_retention_$days")
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                OutlinedButton(
                    onClick = onRunRetentionCleanup,
                    modifier = Modifier.fillMaxWidth().testTag("setting_purge_now_btn")
                ) {
                    Text("Run Retention Cleanup Now")
                }
            }
        }

        // 5. Offline-Only Privacy Architecture & Build Info
        item {
            CyberPanel(
                title = "Zero-Network Privacy Guarantee",
                subtitle = "Build v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) • Offline Diagnostic Tool",
                icon = Icons.Default.CloudOff,
                accentColor = MaterialTheme.colorScheme.tertiary
            ) {
                KeyValueTelemetryRow("Network Transmission", "Disabled (Zero INTERNET Permission)")
                KeyValueTelemetryRow("Android Backup (Cloud)", "Disabled (allowBackup=false)")
                KeyValueTelemetryRow("Credential Storage", "Prohibited (Never Logged or Saved)")
                KeyValueTelemetryRow("Crash Reporting", "Local Sanitized Log + Manual Share Only")
                KeyValueTelemetryRow("CSV Formula Injection Shield", "Enabled")
                KeyValueTelemetryRow("JSON Import Ceiling", "512 KB Strict Schema Validation")
            }
        }
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    testTag: String,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
            Text(text = subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            modifier = Modifier.testTag(testTag)
        )
    }
}
