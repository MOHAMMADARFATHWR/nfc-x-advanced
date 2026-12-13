package com.example.nfcx.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.LockClock
import androidx.compose.material.icons.filled.Password
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.nfcx.domain.model.RecoveryCategory
import com.example.nfcx.ui.components.CyberPanel
import com.example.nfcx.ui.components.EmptyTagStateCard
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.navigation.NfcXDestination
import com.example.nfcx.ui.viewmodel.NfcXUiState
import com.example.ui.theme.AmberWarning

@Composable
fun RecoveryAssistantScreen(
    uiState: NfcXUiState,
    onNavigate: (NfcXDestination) -> Unit
) {
    val report = uiState.activeReport
    if (report == null) {
        Box(modifier = Modifier.fillMaxSize().padding(16.dp)) {
            EmptyTagStateCard(
                icon = Icons.Default.Build,
                title = "Authorized Recovery Assistant",
                description = "Scan a tag to classify whether its configuration is recoverable, credential-dependent, permanently hardware-locked, or requires issuer-managed replacement.",
                actionLabel = "Scan Tag First",
                actionTestTag = "recovery_open_scanner_btn",
                onAction = { onNavigate(NfcXDestination.SCANNER) }
            )
        }
        return
    }

    val plan = report.recoveryPlan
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
        // 1. Classification Verdict Card
        item {
            CyberPanel(
                title = plan.headline,
                subtitle = "Chip: ${report.chipIdentification.chipDisplayName}",
                icon = Icons.Default.Build,
                accentColor = categoryColor
            ) {
                StatusPill(
                    label = plan.category.label.uppercase(),
                    color = categoryColor,
                    modifier = Modifier.padding(bottom = 10.dp)
                )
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

        // 2. Forgotten Password Guidance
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

        // 3. Permanent Hardware Lock Assessment
        item {
            CyberPanel(
                title = "Permanent Lock & Memory Usability",
                subtitle = "OTP lock bit evaluation",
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

        // 4. Encrypted Access Cards Guidance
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

        // 5. All 5 Classification Categories Reference + Ethical Notice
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
