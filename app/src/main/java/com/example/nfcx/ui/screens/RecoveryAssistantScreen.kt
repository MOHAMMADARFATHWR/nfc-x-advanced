package com.example.nfcx.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.FactCheck
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.LockClock
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.nfcx.domain.model.CapabilityVerdict
import com.example.nfcx.domain.model.RecoveryCategory
import com.example.nfcx.security.ReportExporter
import com.example.nfcx.ui.components.CyberPanel
import com.example.nfcx.ui.components.EmptyTagStateCard
import com.example.nfcx.ui.components.KeyValueTelemetryRow
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.navigation.NfcXDestination
import com.example.nfcx.ui.viewmodel.NfcXUiState
import com.example.ui.theme.AmberWarning

@Composable
fun RecoveryAssistantScreen(
    uiState: NfcXUiState,
    onExportReport: (ReportExporter.ExportFormat) -> Unit,
    onNavigate: (NfcXDestination) -> Unit
) {
    val report = uiState.activeReport
    if (report == null) {
        Box(modifier = Modifier.fillMaxSize().padding(16.dp)) {
            EmptyTagStateCard(
                icon = Icons.Default.Build,
                title = "Read-Only Recovery Intelligence",
                description = "Scan a tag to classify exact OTP lock bits vs password protection, evaluate what can be safely changed with owner credentials, and generate a recovery assessment report.",
                actionLabel = "Scan Tag First",
                actionTestTag = "recovery_open_scanner_btn",
                onAction = { onNavigate(NfcXDestination.SCANNER) }
            )
        }
        return
    }

    val plan = report.recoveryPlan
    val sec = report.securityAnalysis
    val chip = report.chipIdentification
    val categoryColor = when (plan.category) {
        RecoveryCategory.RECOVERABLE_CONFIGURATION -> MaterialTheme.colorScheme.tertiary
        RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS -> MaterialTheme.colorScheme.primary
        RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION -> MaterialTheme.colorScheme.error
        RecoveryCategory.UNSUPPORTED_RECOVERY -> AmberWarning
        RecoveryCategory.UNKNOWN_SECURITY_STATUS -> MaterialTheme.colorScheme.secondary
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("recovery_assistant_screen"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Core 3-Question Diagnostic Summary
        item {
            CyberPanel(
                title = plan.headline,
                subtitle = "Read-Only Recovery Intelligence • ${chip.chipDisplayName}",
                icon = Icons.Default.Build,
                accentColor = categoryColor
            ) {
                StatusPill(
                    label = plan.category.label.uppercase(),
                    color = categoryColor,
                    modifier = Modifier.padding(bottom = 10.dp)
                )
                KeyValueTelemetryRow("1. Tag Identity", "${chip.chipDisplayName} (${chip.confidence.label} ${chip.confidenceScore}%)")
                KeyValueTelemetryRow("2. Permanent OTP Locks", sec.otpMemoryLockState.label)
                KeyValueTelemetryRow("   Config / NDEF State", "${sec.configLockState.label} • ${sec.ndefWriteState.label}")
                KeyValueTelemetryRow(
                    "3. Modifiable w/ Credentials",
                    when (plan.canModifyWithCredentials) {
                        true -> "Yes (Authorized owner/issuer credentials)"
                        false -> "No (Permanent hardware restriction)"
                        null -> "Unverified (Inspect missing lock/config pages)"
                    }
                )
                KeyValueTelemetryRow("Readable User Data", "${plan.readableUserBytesEstimate} B", monoValue = true)

                Spacer(Modifier.height(8.dp))
                Text(
                    text = plan.summary,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(Modifier.height(12.dp))
                Text(
                    text = "Recommended Authorized Next Steps:",
                    style = MaterialTheme.typography.titleSmall,
                    color = categoryColor
                )
                Spacer(Modifier.height(4.dp))
                plan.recommendedNextSteps.forEachIndexed { idx, step ->
                    Text(
                        text = "${idx + 1}. $step",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.padding(vertical = 3.dp)
                    )
                }
                if (plan.category == RecoveryCategory.RECOVERABLE_CONFIGURATION) {
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = { onNavigate(NfcXDestination.TAG_EXPLORER) },
                        modifier = Modifier.fillMaxWidth().testTag("recovery_to_explorer_btn")
                    ) {
                        Text("Open Tag Management Studio")
                    }
                }
            }
        }

        // 2. Recovery Capability Matrix
        if (plan.capabilityMatrix.isNotEmpty()) {
            item {
                CyberPanel(
                    title = "Recovery Capability Matrix",
                    subtitle = "What is possible, credential-gated, or permanently impossible",
                    icon = Icons.Default.FactCheck,
                    accentColor = MaterialTheme.colorScheme.primary
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        plan.capabilityMatrix.forEach { item ->
                            val verdictColor = when (item.verdict) {
                                CapabilityVerdict.POSSIBLE -> MaterialTheme.colorScheme.tertiary
                                CapabilityVerdict.REQUIRES_CREDENTIALS -> MaterialTheme.colorScheme.primary
                                CapabilityVerdict.IMPOSSIBLE_PERMANENT -> MaterialTheme.colorScheme.error
                                CapabilityVerdict.UNKNOWN -> AmberWarning
                            }
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                shape = MaterialTheme.shapes.medium,
                                border = BorderStroke(1.dp, verdictColor.copy(alpha = 0.5f))
                            ) {
                                Column(modifier = Modifier.fillMaxWidth().padding(10.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = item.capability,
                                            style = MaterialTheme.typography.titleSmall,
                                            color = MaterialTheme.colorScheme.onSurface,
                                            modifier = Modifier.weight(1f).padding(end = 8.dp)
                                        )
                                        StatusPill(label = item.verdict.label, color = verdictColor, showDot = false)
                                    }
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        text = item.reason,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Migration, Replacement & Recovery Assessment Export
        item {
            CyberPanel(
                title = "Migration & Assessment Export",
                subtitle = "Replacement recommendation & sanitized recovery report",
                icon = Icons.Default.SwapHoriz,
                accentColor = MaterialTheme.colorScheme.secondary
            ) {
                if (plan.recommendedReplacementChip.isNotBlank()) {
                    KeyValueTelemetryRow("Recommended Replacement", plan.recommendedReplacementChip)
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = plan.migrationRecommendation.ifBlank { plan.permanentLockAssessment },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { onExportReport(ReportExporter.ExportFormat.JSON) },
                        modifier = Modifier.weight(1f).testTag("recovery_export_json_btn")
                    ) { Text("Export JSON") }
                    Button(
                        onClick = { onExportReport(ReportExporter.ExportFormat.PDF) },
                        modifier = Modifier.weight(1f).testTag("recovery_export_pdf_btn")
                    ) { Text("Export PDF Report") }
                }
            }
        }

        // 4. Forgotten Password Guidance
        item {
            CyberPanel(
                title = "Forgotten Password Workflow",
                subtitle = "Manufacturer-documented credential options",
                icon = Icons.Default.Password,
                accentColor = MaterialTheme.colorScheme.primary
            ) {
                plan.forgottenPasswordGuidance.forEach { line ->
                    Text(
                        text = "• $line",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 3.dp)
                    )
                }
            }
        }

        // 5. Permanent Hardware Lock Assessment
        item {
            CyberPanel(
                title = "Permanent Lock & Memory Usability",
                subtitle = "Verified OTP lock bit evaluation",
                icon = Icons.Default.LockClock,
                accentColor = AmberWarning
            ) {
                Text(
                    text = plan.permanentLockAssessment,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
        }

        // 6. Encrypted Access Cards Guidance
        item {
            CyberPanel(
                title = "Encrypted Access Cards & Issuer Recovery",
                subtitle = "Enterprise & administrative credential workflows",
                icon = Icons.Default.CreditCard,
                accentColor = MaterialTheme.colorScheme.secondary
            ) {
                plan.encryptedAccessCardGuidance.forEach { line ->
                    Text(
                        text = "• $line",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 3.dp)
                    )
                }
            }
        }

        // 7. Ethical Notice
        item {
            Surface(
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.55f),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.tertiary.copy(alpha = 0.6f))
            ) {
                Column(modifier = Modifier.fillMaxWidth().padding(16.dp)) {
                    CyberPanel(
                        title = "Ethical Cybersecurity Safeguard",
                        icon = Icons.Default.GppGood,
                        accentColor = MaterialTheme.colorScheme.tertiary
                    ) {
                        Text(
                            text = plan.ethicalSafeguardNotice,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }
        }
    }
}
