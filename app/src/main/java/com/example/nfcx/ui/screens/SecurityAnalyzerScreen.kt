package com.example.nfcx.ui.screens

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.GridOn
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.nfcx.domain.model.ConfigLockState
import com.example.nfcx.domain.model.NdefWriteCapabilityState
import com.example.nfcx.domain.model.OtpMemoryLockState
import com.example.nfcx.ui.components.CyberPanel
import com.example.nfcx.ui.components.EmptyTagStateCard
import com.example.nfcx.ui.components.KeyValueTelemetryRow
import com.example.nfcx.ui.components.SeverityBadge
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.navigation.NfcXDestination
import com.example.nfcx.ui.viewmodel.NfcXUiState
import com.example.ui.theme.AmberWarning

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SecurityAnalyzerScreen(
    uiState: NfcXUiState,
    onNavigate: (NfcXDestination) -> Unit
) {
    val report = uiState.activeReport
    if (report == null) {
        Box(modifier = Modifier.fillMaxSize().padding(16.dp)) {
            EmptyTagStateCard(
                icon = Icons.Default.Security,
                title = "Security Configuration Analyzer",
                description = "Scan an NTAG213/215/216, MIFARE Classic, DESFire, or ISO 15693 tag to inspect exact bit-level lock maps, password configuration, access conditions, and cryptographic capabilities.",
                actionLabel = "Open Scanner",
                actionTestTag = "security_open_scanner_btn",
                onAction = { onNavigate(NfcXDestination.SCANNER) }
            )
        }
        return
    }

    val sec = report.securityAnalysis

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("security_analyzer_screen"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Separated Security Posture Overview
        item {
            val postureColor = when {
                sec.permanentLockDetected -> MaterialTheme.colorScheme.error
                sec.authRequired == true -> MaterialTheme.colorScheme.primary
                sec.ndefWriteState == NdefWriteCapabilityState.NDEF_READ_ONLY -> AmberWarning
                else -> MaterialTheme.colorScheme.tertiary
            }
            CyberPanel(
                title = sec.overallStatus,
                subtitle = "${report.chipIdentification.chipDisplayName} • ${sec.protectionLevel}",
                icon = Icons.Default.Security,
                accentColor = postureColor,
                trailing = {
                    StatusPill(
                        label = when {
                            sec.permanentLockDetected -> "OTP LOCKED"
                            sec.authRequired == true -> "AUTH GATED"
                            sec.ndefWriteState == NdefWriteCapabilityState.NDEF_READ_ONLY -> "NDEF RO"
                            else -> "OPEN"
                        },
                        color = postureColor
                    )
                }
            ) {
                // Explicitly separated 4-dimension lock status pills
                Text(
                    text = "Separated Restriction States (Read-Only != Proven OTP Lock):",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(Modifier.height(6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    val ndefColor = when (sec.ndefWriteState) {
                        NdefWriteCapabilityState.WRITABLE -> MaterialTheme.colorScheme.tertiary
                        NdefWriteCapabilityState.NDEF_READ_ONLY -> AmberWarning
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    val otpColor = when (sec.otpMemoryLockState) {
                        OtpMemoryLockState.NONE -> MaterialTheme.colorScheme.tertiary
                        OtpMemoryLockState.PARTIAL_OTP_LOCK -> AmberWarning
                        OtpMemoryLockState.FULL_OTP_LOCK -> MaterialTheme.colorScheme.error
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    val cfgColor = when (sec.configLockState) {
                        ConfigLockState.UNLOCKED -> MaterialTheme.colorScheme.tertiary
                        ConfigLockState.PERMANENTLY_LOCKED -> MaterialTheme.colorScheme.error
                        ConfigLockState.PROTECTED_UNREADABLE -> AmberWarning
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    StatusPill(label = sec.ndefWriteState.label, color = ndefColor)
                    StatusPill(label = sec.otpMemoryLockState.label, color = otpColor)
                    StatusPill(label = sec.configLockState.label, color = cfgColor)
                }

                Spacer(Modifier.height(10.dp))
                KeyValueTelemetryRow("Authentication Required", sec.authRequired?.toString()?.uppercase() ?: "Unknown")
                KeyValueTelemetryRow("Password Protection", sec.passwordProtectionConfigured?.let { if (it) "Enabled" else "Disabled" } ?: "Not Applicable / Unknown")
                if (sec.auth0Page != null) {
                    KeyValueTelemetryRow("AUTH0 Start Page", "Page ${sec.auth0Page} (0x${sec.auth0Page.toString(16).uppercase().padStart(2, '0')})", monoValue = true)
                }
                if (sec.accessByteHex != null) {
                    KeyValueTelemetryRow("ACCESS Register (CFG1)", sec.accessByteHex, monoValue = true)
                }
                KeyValueTelemetryRow("Read Protection (PROT)", sec.readProtectionEnabled?.let { if (it) "Read + Write Protected" else "Open Read" } ?: "Unavailable")
                KeyValueTelemetryRow("Config Lock (CFGLCK)", sec.configLockState.label)
                if (sec.authLimitAttempts != null) {
                    KeyValueTelemetryRow("Failed Attempt Limit", if (sec.authLimitAttempts == 0) "Unlimited (0)" else "${sec.authLimitAttempts} attempts (AUTHLIM)", monoValue = true)
                }
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = { onNavigate(NfcXDestination.RECOVERY_ASSISTANT) },
                    modifier = Modifier.fillMaxWidth().testTag("security_to_recovery_btn")
                ) {
                    Text("Open Read-Only Recovery Intelligence")
                }
            }
        }

        // 2. Bit-Level Datasheet Lock Map (Type 2 NTAG / Ultralight)
        sec.decodedLockState?.let { lockMap ->
            item {
                CyberPanel(
                    title = "Datasheet Bit-Level Lock Map",
                    subtitle = "Individual OTP page locks, block-lock controls & ignored RFU bytes",
                    icon = Icons.Default.GridOn,
                    accentColor = if (lockMap.hasAnyVerifiedOtpLock) AmberWarning else MaterialTheme.colorScheme.tertiary
                ) {
                    KeyValueTelemetryRow("Static Lock Bytes (Page 2)", lockMap.rawStaticLockHex ?: "Unreadable", monoValue = true)
                    if (lockMap.rawDynamicLockHex != null) {
                        KeyValueTelemetryRow("Dynamic Lock Bytes", lockMap.rawDynamicLockHex, monoValue = true)
                    }
                    KeyValueTelemetryRow("Capability Container (Page 3)", if (lockMap.ccLocked) "OTP Locked (L_CC=1)" else "Unlocked (L_CC=0)")
                    KeyValueTelemetryRow("Locked User Pages", "${lockMap.lockedUserPagesCount} / ${lockMap.totalUserPagesCount}", monoValue = true)

                    if (lockMap.lockedRanges.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Verified OTP-Locked Page Ranges:",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.error
                        )
                        Spacer(Modifier.height(4.dp))
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            lockMap.lockedRanges.forEach { range ->
                                StatusPill(
                                    label = "${range.rangeLabel()} (${range.bitLabel})",
                                    color = MaterialTheme.colorScheme.error,
                                    showDot = false
                                )
                            }
                        }
                    }

                    if (lockMap.blockLockControls.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Block-Lock Controls Active (Freeze Lock Bits Only):",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                        lockMap.blockLockControls.forEach { bl ->
                            Text(
                                text = "• $bl",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(vertical = 2.dp)
                            )
                        }
                    }

                    if (lockMap.reservedBitsNotes.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "RFU / Factory Bytes Excluded (Not Locks):",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.tertiary
                        )
                        lockMap.reservedBitsNotes.forEach { note ->
                            Text(
                                text = "• $note",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(vertical = 2.dp)
                            )
                        }
                    }
                }
            }
        }

        // 3. Evidence-Based Security Findings
        item {
            CyberPanel(
                title = "Security Configuration Findings",
                subtitle = "Documented register & protocol checks",
                icon = Icons.Default.Lock
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    sec.findings.forEach { finding ->
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            shape = MaterialTheme.shapes.medium,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                        ) {
                            Column(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = finding.title,
                                        style = MaterialTheme.typography.titleSmall,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.weight(1f).padding(end = 8.dp)
                                    )
                                    SeverityBadge(finding.severity)
                                }
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = finding.detail,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        }

        // 4. Cryptographic & Key Management Profile
        item {
            CyberPanel(
                title = "Cryptographic Capabilities & Key Management",
                icon = Icons.Default.Key,
                accentColor = MaterialTheme.colorScheme.secondary
            ) {
                sec.cryptoCapabilities.forEach { cap ->
                    Text(
                        text = "• $cap",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.padding(vertical = 2.dp)
                    )
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    text = sec.keyManagementRequirements,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // 5. Unavailable / Unsupported Security Metadata Transparency
        item {
            CyberPanel(
                title = "Unavailable or Write-Only Security Metadata",
                subtitle = "Transparent reporting of non-inspectable hardware state",
                icon = Icons.Default.VisibilityOff,
                accentColor = AmberWarning
            ) {
                sec.unavailableMetadata.forEach { note ->
                    Text(
                        text = "• $note",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 2.dp)
                    )
                }
            }
        }
    }
}
