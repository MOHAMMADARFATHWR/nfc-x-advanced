package com.example.nfcx.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Nfc
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.nfcx.domain.model.DiagnosticSeverity
import com.example.nfcx.ui.components.ConfidencePill
import com.example.nfcx.ui.components.CyberPanel
import com.example.nfcx.ui.components.KeyValueTelemetryRow
import com.example.nfcx.ui.components.SeverityBadge
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.navigation.NfcXDestination
import com.example.nfcx.ui.viewmodel.NfcHardwareAvailability
import com.example.nfcx.ui.viewmodel.NfcXUiState
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.JetBrainsMonoFontFamily

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DashboardScreen(
    uiState: NfcXUiState,
    onNavigate: (NfcXDestination) -> Unit,
    onOpenNfcSettings: () -> Unit,
    onLoadQuickSimulation: () -> Unit
) {
    val nfcColor = when (uiState.nfcAvailability) {
        NfcHardwareAvailability.READY -> MaterialTheme.colorScheme.tertiary
        NfcHardwareAvailability.DISABLED -> AmberWarning
        NfcHardwareAvailability.UNAVAILABLE -> MaterialTheme.colorScheme.secondary
    }
    val attachedReaders = uiState.externalReaders.filter { it.isCurrentlyAttached }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("dashboard_screen"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Hero Banner with Macro Hardware Render
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.extraLarge,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.4f)),
                color = MaterialTheme.colorScheme.surfaceContainer
            ) {
                Box(modifier = Modifier.fillMaxWidth().height(216.dp)) {
                    Image(
                        painter = painterResource(id = R.drawable.img_dashboard_hero_1797161604190),
                        contentDescription = stringResource(R.string.cd_nfc_hero),
                        contentScale = ContentScale.Crop,
                        modifier = Modifier.fillMaxSize()
                    )
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(
                                Brush.horizontalGradient(
                                    colors = listOf(
                                        MaterialTheme.colorScheme.background.copy(alpha = 0.96f),
                                        MaterialTheme.colorScheme.background.copy(alpha = 0.78f),
                                        Color.Transparent
                                    )
                                )
                            )
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(20.dp),
                        verticalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            StatusPill(
                                label = uiState.nfcAvailability.label,
                                color = nfcColor
                            )
                            StatusPill(
                                label = if (uiState.settings.readOnlySafeMode) "READ-ONLY SAFE" else "WRITE ARMED",
                                color = if (uiState.settings.readOnlySafeMode) MaterialTheme.colorScheme.primary else AmberWarning,
                                showDot = false
                            )
                        }

                        Column {
                            Text(
                                text = "NFC-X ADVANCED",
                                style = MaterialTheme.typography.headlineMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "RF Diagnostics • Memory Forensics • Authorized Recovery",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Button(
                                onClick = { onNavigate(NfcXDestination.SCANNER) },
                                modifier = Modifier.testTag("dashboard_open_scanner_button")
                            ) {
                                Icon(Icons.Default.Nfc, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("Live Scanner")
                            }
                            if (uiState.nfcAvailability == NfcHardwareAvailability.DISABLED) {
                                OutlinedButton(
                                    onClick = onOpenNfcSettings,
                                    modifier = Modifier.testTag("dashboard_enable_nfc_button")
                                ) {
                                    Text("Enable NFC")
                                }
                            } else if (uiState.activeReport == null && uiState.settings.developerSimulationEnabled) {
                                OutlinedButton(
                                    onClick = onLoadQuickSimulation,
                                    modifier = Modifier.testTag("dashboard_quick_sim_button")
                                ) {
                                    Text("Dev Sim Tag")
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Scan Statistics Strip
        item {
            val report = uiState.activeReport
            val passCount = report?.diagnostics?.count { it.severity == DiagnosticSeverity.PASS } ?: 0
            val totalRules = report?.diagnostics?.size ?: 0
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                StatMetricCard(
                    modifier = Modifier.weight(1f),
                    label = "SCANS LOGGED",
                    value = uiState.totalScansCount.toString(),
                    accent = MaterialTheme.colorScheme.primary
                )
                StatMetricCard(
                    modifier = Modifier.weight(1f),
                    label = "EXT READERS",
                    value = attachedReaders.size.toString(),
                    accent = if (attachedReaders.isNotEmpty()) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.secondary
                )
                StatMetricCard(
                    modifier = Modifier.weight(1f),
                    label = "DIAG PASS",
                    value = if (totalRules > 0) "$passCount/$totalRules" else "--",
                    accent = MaterialTheme.colorScheme.tertiary
                )
            }
        }

        // 3. Last Scanned Tag Telemetry
        item {
            val report = uiState.activeReport
            CyberPanel(
                title = "Last Scanned Transponder",
                subtitle = if (report == null) "Tap a physical NFC tag or launch a simulation" else report.readerName,
                icon = Icons.Default.Radar,
                trailing = {
                    if (report != null) {
                        ConfidencePill(
                            confidence = report.chipIdentification.confidence,
                            score = report.chipIdentification.confidenceScore
                        )
                    }
                }
            ) {
                if (report == null) {
                    Text(
                        text = "No active transponder in session. Hold any ISO 14443-A/B, ISO 15693, FeliCa, NTAG21x, MIFARE, or DESFire tag against the back of the device.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    if (report.isSimulated) {
                        StatusPill(
                            label = "DEV SIMULATION — NOT LIVE RF",
                            color = AmberWarning,
                            modifier = Modifier.padding(bottom = 8.dp)
                        )
                    }
                    KeyValueTelemetryRow("Chip Family", report.chipIdentification.chipDisplayName)
                    KeyValueTelemetryRow("UID", report.uidHex, monoValue = true)
                    KeyValueTelemetryRow("Manufacturer", report.chipIdentification.manufacturer)
                    KeyValueTelemetryRow(
                        "Accessible Memory",
                        "${report.memoryLayout.accessibleBytes} B / ${report.memoryLayout.totalCapacityBytes ?: "?"} B",
                        monoValue = true
                    )
                    KeyValueTelemetryRow("Security", report.securityAnalysis.overallStatus)
                    KeyValueTelemetryRow("RF Latency", "${report.responseTimeMs} ms", monoValue = true)
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { onNavigate(NfcXDestination.MEMORY_STUDIO) },
                            modifier = Modifier.weight(1f).testTag("dashboard_to_memory_btn")
                        ) {
                            Text("Memory")
                        }
                        OutlinedButton(
                            onClick = { onNavigate(NfcXDestination.SECURITY_ANALYZER) },
                            modifier = Modifier.weight(1f).testTag("dashboard_to_security_btn")
                        ) {
                            Text("Security")
                        }
                        OutlinedButton(
                            onClick = { onNavigate(NfcXDestination.RECOVERY_ASSISTANT) },
                            modifier = Modifier.weight(1f).testTag("dashboard_to_recovery_btn")
                        ) {
                            Text("Recovery")
                        }
                    }
                }
            }
        }

        // 4. Connected External Reader Card
        item {
            CyberPanel(
                title = "External Reader Bridge",
                subtitle = if (attachedReaders.isNotEmpty()) "${attachedReaders.size} hardware reader(s) attached" else "USB OTG CCID / PN532 / Proxmark3 / BLE",
                icon = Icons.Default.Usb,
                accentColor = MaterialTheme.colorScheme.secondary,
                trailing = {
                    OutlinedButton(
                        onClick = { onNavigate(NfcXDestination.HARDWARE_LAB) },
                        modifier = Modifier.testTag("dashboard_hardware_lab_btn")
                    ) {
                        Text("Inspect")
                    }
                }
            ) {
                if (attachedReaders.isEmpty()) {
                    Text(
                        text = "USB Host OTG: ${if (uiState.usbHostSupported) "Supported" else "Unavailable"} • No external NFC reader attached. Connect an ACR122U, ACR1252U, CCID, PN532 UART, or paired BLE reader.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    attachedReaders.forEach { reader ->
                        KeyValueTelemetryRow(reader.name, reader.compatibilityStatus.label)
                    }
                }
            }
        }

        // 5. Recent Diagnostics Rules
        if (uiState.activeReport != null) {
            item {
                val rules = uiState.activeReport.diagnostics.take(4)
                CyberPanel(
                    title = "Recent Diagnostics Engine Output",
                    subtitle = "Rule-based classification & verification",
                    icon = Icons.Default.CheckCircle,
                    accentColor = MaterialTheme.colorScheme.tertiary
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        rules.forEach { rule ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                    Text(
                                        text = "${rule.ruleId} • ${rule.title}",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Text(
                                        text = rule.detail,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                SeverityBadge(rule.severity)
                            }
                        }
                    }
                }
            }
        }

        // 6. Supported Protocol Matrix
        item {
            val supportedTechs = listOf(
                "ISO 14443-A", "ISO 14443-B", "ISO 15693", "ISO-DEP",
                "NFC-A/B/F/V", "NDEF T1–T5", "NTAG213/215/216",
                "MIFARE Ultralight", "MIFARE DESFire", "MIFARE Classic (HW)", "FeliCa"
            )
            CyberPanel(
                title = "Supported Protocols & Chip Families",
                subtitle = "100% offline local rule-based detection engine",
                icon = Icons.Default.Memory
            ) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    supportedTechs.forEach { label ->
                        StatusPill(
                            label = label,
                            color = MaterialTheme.colorScheme.primary,
                            showDot = false
                        )
                    }
                }
            }
        }

        // 7. Quick Access to All 10 Platform Modules
        item {
            CyberPanel(
                title = "Platform Modules",
                subtitle = "Direct access to all diagnostic & research suites",
                icon = Icons.Default.Security,
                accentColor = MaterialTheme.colorScheme.secondary
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    NfcXDestination.entries.filter { it != NfcXDestination.DASHBOARD }.chunked(2).forEach { pair ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            pair.forEach { dest ->
                                Surface(
                                    modifier = Modifier
                                        .weight(1f)
                                        .clip(MaterialTheme.shapes.medium)
                                        .clickable { onNavigate(dest) }
                                        .testTag("dashboard_module_${dest.routeId}"),
                                    shape = MaterialTheme.shapes.medium,
                                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                                ) {
                                    Row(
                                        modifier = Modifier.padding(12.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            Icon(
                                                imageVector = dest.selectedIcon,
                                                contentDescription = dest.label,
                                                tint = MaterialTheme.colorScheme.primary,
                                                modifier = Modifier.size(18.dp)
                                            )
                                            Spacer(Modifier.width(8.dp))
                                            Text(
                                                text = dest.label,
                                                style = MaterialTheme.typography.titleSmall,
                                                color = MaterialTheme.colorScheme.onSurface,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                        Icon(
                                            imageVector = Icons.AutoMirrored.Filled.ArrowForward,
                                            contentDescription = null,
                                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.size(14.dp)
                                        )
                                    }
                                }
                            }
                            if (pair.size == 1) Spacer(Modifier.weight(1f))
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun StatMetricCard(
    modifier: Modifier,
    label: String,
    value: String,
    accent: Color
) {
    Surface(
        modifier = modifier,
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.35f))
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = value,
                style = MaterialTheme.typography.headlineSmall.copy(
                    fontFamily = JetBrainsMonoFontFamily,
                    fontWeight = FontWeight.Bold
                ),
                color = accent
            )
        }
    }
}
