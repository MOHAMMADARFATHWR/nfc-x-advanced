package com.example.nfcx.ui.screens

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.DataObject
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Nfc
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.nfcx.nfc.SimulatedTagProfiles
import com.example.nfcx.ui.components.ConfidencePill
import com.example.nfcx.ui.components.CyberPanel
import com.example.nfcx.ui.components.KeyValueTelemetryRow
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.navigation.NfcXDestination
import com.example.nfcx.ui.viewmodel.NfcHardwareAvailability
import com.example.nfcx.ui.viewmodel.NfcXUiState
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.JetBrainsMonoFontFamily

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ScannerScreen(
    uiState: NfcXUiState,
    onToggleReadOnly: (Boolean) -> Unit,
    onLoadSimulation: (String) -> Unit,
    onNavigate: (NfcXDestination) -> Unit,
    onOpenNfcSettings: () -> Unit
) {
    val pulseTransition = rememberInfiniteTransition(label = "rf_pulse")
    val pulseRadius by pulseTransition.animateFloat(
        initialValue = 0.25f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1900, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "pulse_radius"
    )
    val pulseAlpha = (1f - pulseRadius).coerceIn(0f, 1f)
    val primaryColor = MaterialTheme.colorScheme.primary
    val activeAccent = when {
        uiState.pendingWriteAction != null -> AmberWarning
        uiState.nfcAvailability == NfcHardwareAvailability.READY -> primaryColor
        else -> MaterialTheme.colorScheme.secondary
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("scanner_screen"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Live RF Field Radar & Discovery Telemetry
        item {
            CyberPanel(
                title = "Real-Time NFC Discovery Engine",
                subtitle = if (uiState.pendingWriteAction != null) {
                    "ARMED: ${uiState.pendingWriteAction.label}"
                } else {
                    "13.56 MHz RF Listener • Auto Protocol Detection"
                },
                icon = Icons.Default.Nfc,
                accentColor = activeAccent
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(164.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Canvas(modifier = Modifier.size(152.dp)) {
                        val maxR = size.minDimension / 2f
                        drawCircle(
                            color = activeAccent.copy(alpha = 0.14f),
                            radius = maxR * 0.92f,
                            style = Stroke(width = 1.5f)
                        )
                        drawCircle(
                            color = activeAccent.copy(alpha = 0.22f),
                            radius = maxR * 0.62f,
                            style = Stroke(width = 1.5f)
                        )
                        if (uiState.isScanningActive) {
                            drawCircle(
                                color = activeAccent.copy(alpha = pulseAlpha * 0.7f),
                                radius = maxR * pulseRadius,
                                style = Stroke(width = 3f)
                            )
                        }
                    }
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(
                            imageVector = Icons.Default.Nfc,
                            contentDescription = "NFC antenna field indicator",
                            tint = activeAccent,
                            modifier = Modifier.size(40.dp)
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = when {
                                uiState.isBusy -> "TRANSCEIVING..."
                                uiState.pendingWriteAction != null -> "TAP AUTHORIZED TAG"
                                uiState.nfcAvailability == NfcHardwareAvailability.READY -> "HOLD TAG TO ANTENNA"
                                uiState.nfcAvailability == NfcHardwareAvailability.DISABLED -> "NFC RADIO OFF"
                                else -> "USE DEV SIM / USB HAL"
                            },
                            style = MaterialTheme.typography.labelMedium,
                            color = activeAccent
                        )
                    }
                }

                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Read-Only Safe Scanning Mode",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "Prevents accidental writes or lock commands on tapped tags.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = uiState.settings.readOnlySafeMode,
                        onCheckedChange = onToggleReadOnly,
                        modifier = Modifier.testTag("scanner_readonly_switch")
                    )
                }

                if (uiState.nfcAvailability == NfcHardwareAvailability.DISABLED) {
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = onOpenNfcSettings,
                        modifier = Modifier.fillMaxWidth().testTag("scanner_enable_nfc_btn")
                    ) {
                        Text("Open Android NFC Settings")
                    }
                }
            }
        }

        // 2. Live Tag Inspection Readout
        val report = uiState.activeReport
        if (report != null) {
            item {
                CyberPanel(
                    title = report.chipIdentification.chipDisplayName,
                    subtitle = "${report.chipIdentification.forumType.label} • ${report.connectionStatus}",
                    icon = Icons.Default.Speed,
                    trailing = {
                        ConfidencePill(
                            confidence = report.chipIdentification.confidence,
                            score = report.chipIdentification.confidenceScore
                        )
                    }
                ) {
                    if (report.isSimulated) {
                        StatusPill(
                            label = "DEV SIMULATION PROFILE",
                            color = AmberWarning,
                            modifier = Modifier.padding(bottom = 10.dp)
                        )
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.padding(bottom = 12.dp)
                    ) {
                        report.chipIdentification.detectedTechnologies.forEach { tech ->
                            StatusPill(
                                label = tech.name.replace('_', '-'),
                                color = MaterialTheme.colorScheme.primary,
                                showDot = false
                            )
                        }
                    }

                    KeyValueTelemetryRow("UID", report.uidHex, monoValue = true)
                    KeyValueTelemetryRow("Manufacturer", report.chipIdentification.manufacturer)
                    KeyValueTelemetryRow("ATQA / SAK", "${report.chipIdentification.atqaHex ?: "N/A"} / ${report.chipIdentification.sakHex ?: "N/A"}", monoValue = true)
                    if (report.chipIdentification.atsHex != null) {
                        KeyValueTelemetryRow("ATS / Historical", report.chipIdentification.atsHex, monoValue = true)
                    }
                    if (report.chipIdentification.getVersionHex != null) {
                        KeyValueTelemetryRow("GET_VERSION", report.chipIdentification.getVersionHex, monoValue = true)
                    }
                    KeyValueTelemetryRow("Response Latency", "${report.responseTimeMs} ms", monoValue = true)
                    KeyValueTelemetryRow(
                        "Accessible Memory",
                        "${report.memoryLayout.accessibleBytes} B / ${report.memoryLayout.totalCapacityBytes ?: "?"} B",
                        monoValue = true
                    )
                    KeyValueTelemetryRow(
                        "Lock / Security",
                        "${report.securityAnalysis.otpMemoryLockState.label} • ${report.securityAnalysis.ndefWriteState.label}"
                    )

                    if (report.chipIdentification.evidenceReasons.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            shape = MaterialTheme.shapes.medium,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(3.dp)
                            ) {
                                Text(
                                    text = "CONFIDENCE EVIDENCE (${report.chipIdentification.confidence.label} • ${report.chipIdentification.confidenceScore}%)",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                report.chipIdentification.evidenceReasons.take(3).forEach { evidence ->
                                    Text(
                                        text = "• $evidence",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { onNavigate(NfcXDestination.MEMORY_STUDIO) },
                            modifier = Modifier.weight(1f).testTag("scanner_open_memory_btn")
                        ) {
                            Text("Memory")
                        }
                        Button(
                            onClick = { onNavigate(NfcXDestination.SECURITY_ANALYZER) },
                            modifier = Modifier.weight(1f).testTag("scanner_open_security_btn")
                        ) {
                            Text("Security")
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { onNavigate(NfcXDestination.RECOVERY_ASSISTANT) },
                            modifier = Modifier.weight(1f).testTag("scanner_open_recovery_btn")
                        ) {
                            Text("Recovery")
                        }
                        OutlinedButton(
                            onClick = { onNavigate(NfcXDestination.TAG_EXPLORER) },
                            modifier = Modifier.weight(1f).testTag("scanner_open_explorer_btn")
                        ) {
                            Text("Write / Explorer")
                        }
                    }
                }
            }

            // 3. Instant NDEF & Raw Hex Viewer
            item {
                CyberPanel(
                    title = "NDEF Decoder & Raw Hex Viewer",
                    subtitle = if (report.ndefSummary.isPresent) {
                        "${report.ndefSummary.records.size} record(s) • ${report.ndefSummary.usedSizeBytes} / ${report.ndefSummary.maxSizeBytes ?: "?"} B"
                    } else {
                        "No NDEF message detected"
                    },
                    icon = Icons.Default.DataObject,
                    accentColor = MaterialTheme.colorScheme.secondary
                ) {
                    if (report.ndefSummary.records.isEmpty()) {
                        Text(
                            text = "No formatted NDEF records present on this tag.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            report.ndefSummary.records.forEach { rec ->
                                Surface(
                                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                    shape = MaterialTheme.shapes.medium,
                                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                                ) {
                                    Column(modifier = Modifier.padding(12.dp)) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Text(
                                                text = "#${rec.index + 1} ${rec.recordKind.label}",
                                                style = MaterialTheme.typography.titleSmall,
                                                color = MaterialTheme.colorScheme.primary
                                            )
                                            Text(
                                                text = "${rec.payloadSizeBytes} B",
                                                style = MaterialTheme.typography.labelMedium,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        Spacer(Modifier.height(4.dp))
                                        Text(
                                            text = rec.decodedPayload,
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                        Spacer(Modifier.height(6.dp))
                                        Text(
                                            text = "TNF: ${rec.tnfName} • Type: ${rec.typeString}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Text(
                                            text = "HEX: ${rec.payloadHex}",
                                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }
                        }
                    }

                    if (!report.ndefSummary.rawMessageHex.isNullOrBlank()) {
                        Spacer(Modifier.height(10.dp))
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(
                                    MaterialTheme.colorScheme.background,
                                    MaterialTheme.shapes.small
                                )
                                .padding(10.dp)
                        ) {
                            Text(
                                text = "RAW NDEF HEX:\n${report.ndefSummary.rawMessageHex}",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
                }
            }
        }

        // 4. Developer Simulation Lab (Explicitly Labeled)
        if (uiState.settings.developerSimulationEnabled) {
            item {
                CyberPanel(
                    title = "Developer Simulation Tag Environment",
                    subtitle = "Synthetic test profiles for diagnostics & UI verification without physical NFC hardware",
                    icon = Icons.Default.BugReport,
                    accentColor = AmberWarning
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        SimulatedTagProfiles.allProfiles.forEach { profile ->
                            Surface(
                                shape = MaterialTheme.shapes.medium,
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                        Text(
                                            text = profile.title,
                                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                        Text(
                                            text = profile.subtitle,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    OutlinedButton(
                                        onClick = { onLoadSimulation(profile.id) },
                                        modifier = Modifier.testTag("sim_profile_${profile.id}")
                                    ) {
                                        Text("Simulate")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 5. Ethical Safeguard Notice
        item {
            CyberPanel(
                title = "Read-Only Integrity Guarantee",
                icon = Icons.Default.Lock,
                accentColor = MaterialTheme.colorScheme.tertiary
            ) {
                Text(
                    text = "Scanner defaults to non-destructive read-only inspection. Protected memory pages and unauthenticated MIFARE sectors are strictly flagged as inaccessible without brute-forcing.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
