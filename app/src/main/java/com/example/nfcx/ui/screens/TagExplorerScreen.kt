package com.example.nfcx.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material.icons.filled.EditNote
import androidx.compose.material.icons.filled.Explore
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.example.nfcx.domain.detection.ChipProfileRegistry
import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.TagOperationOutcome
import com.example.nfcx.domain.model.TagWriteMode
import com.example.nfcx.ui.components.ConfidencePill
import com.example.nfcx.ui.components.CyberPanel
import com.example.nfcx.ui.components.DestructiveOperationDialog
import com.example.nfcx.ui.components.EmptyTagStateCard
import com.example.nfcx.ui.components.KeyValueTelemetryRow
import com.example.nfcx.ui.components.PermanentLockReviewDialog
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.navigation.NfcXDestination
import com.example.nfcx.ui.viewmodel.NfcXUiState
import com.example.nfcx.ui.viewmodel.PendingTagWriteAction
import com.example.ui.theme.AmberContainerDark
import com.example.ui.theme.AmberWarning

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun TagExplorerScreen(
    uiState: NfcXUiState,
    onSelectWriteMode: (TagWriteMode) -> Unit,
    onArmWriteAction: (PendingTagWriteAction) -> Unit,
    onCancelPendingWrite: () -> Unit,
    onToggleReadOnly: (Boolean) -> Unit,
    onNavigate: (NfcXDestination) -> Unit
) {
    var textPayload by remember { mutableStateOf("") }
    var uriPayload by remember { mutableStateOf("https://") }
    var contactName by remember { mutableStateOf("") }
    var contactPhone by remember { mutableStateOf("") }
    var contactEmail by remember { mutableStateOf("") }
    var wifiSsid by remember { mutableStateOf("") }
    var wifiPass by remember { mutableStateOf("") }
    var wifiOpen by remember { mutableStateOf(false) }
    var appPackage by remember { mutableStateOf("com.example.app") }
    var ntagPwdHex by remember { mutableStateOf("") }
    var ntagPackHex by remember { mutableStateOf("504B") }
    var ntagAuth0 by remember { mutableStateOf("16") }
    var ntagProtectReads by remember { mutableStateOf(false) }

    var pendingDestructiveConfirmation by remember { mutableStateOf<Pair<String, PendingTagWriteAction>?>(null) }

    pendingDestructiveConfirmation?.let { (warningMsg, action) ->
        val activeReport = uiState.activeReport
        val chipFamily = activeReport?.chipIdentification?.chipFamily ?: ChipFamily.UNKNOWN
        val chipProfile = ChipProfileRegistry.profileFor(chipFamily)

        when (action) {
            PendingTagWriteAction.MakeReadOnly -> {
                PermanentLockReviewDialog(
                    operationTitle = "Permanent Read-Only Lock",
                    chipLabel = activeReport?.chipIdentification?.chipDisplayName ?: "Unscanned NFC Tag (Scan recommended first)",
                    uidLabel = activeReport?.uidHex,
                    affectedPages = chipProfile.permanentLockAffectedRegions,
                    expectedResult = "Tag transitions to permanent read-only (Ndef.isWritable=false). Stored NDEF data remains readable, all future writes are blocked.",
                    irreversibleConsequences = warningMsg,
                    requiredKeyword = "LOCK",
                    confirmButtonLabel = "Arm Permanent Lock",
                    onConfirm = {
                        pendingDestructiveConfirmation = null
                        onArmWriteAction(action)
                    },
                    onDismiss = { pendingDestructiveConfirmation = null }
                )
            }
            is PendingTagWriteAction.ConfigureNtagPassword -> {
                val affected = listOf(
                    "PWD Page (${chipProfile.pwdPage ?: "43/133/229"}) — 32-bit write-only password",
                    "PACK Page (${chipProfile.packPage ?: "44/134/230"}) — 16-bit password acknowledge",
                    "CFG1 ACCESS (${chipProfile.cfg1Page ?: "42/132/228"}) — PROT=${if (action.protectReads) "1 (Read+Write)" else "0 (Write only)"}",
                    "CFG0 AUTH0 (${chipProfile.cfg0Page ?: "41/131/227"}) — Protection starts at Page ${action.auth0Page}"
                )
                PermanentLockReviewDialog(
                    operationTitle = "NTAG21x Password Configuration",
                    chipLabel = activeReport?.chipIdentification?.chipDisplayName ?: "NXP NTAG213 / 215 / 216",
                    uidLabel = activeReport?.uidHex,
                    affectedPages = affected,
                    expectedResult = "Pages ${action.auth0Page}+ require PWD_AUTH (0x1B) for ${if (action.protectReads) "READ and WRITE" else "WRITE"} operations. Verified via per-page ACK + CFG0/CFG1 read-back.",
                    irreversibleConsequences = warningMsg,
                    requiredKeyword = null,
                    confirmButtonLabel = "Arm Password Write",
                    onConfirm = {
                        pendingDestructiveConfirmation = null
                        onArmWriteAction(action)
                    },
                    onDismiss = { pendingDestructiveConfirmation = null }
                )
            }
            else -> {
                DestructiveOperationDialog(
                    title = "Confirm ${action.label}",
                    warningBody = warningMsg,
                    confirmLabel = "Arm Operation",
                    onConfirm = {
                        pendingDestructiveConfirmation = null
                        onArmWriteAction(action)
                    },
                    onDismiss = { pendingDestructiveConfirmation = null }
                )
            }
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("tag_explorer_screen"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Tag Fingerprint & Classification Evidence
        item {
            val report = uiState.activeReport
            if (report == null) {
                EmptyTagStateCard(
                    icon = Icons.Default.Explore,
                    title = "No Active Tag Fingerprint",
                    description = "Scan a physical NFC transponder or load a Developer Simulation profile in Scanner to inspect chip classification evidence.",
                    actionLabel = "Go to Scanner",
                    actionTestTag = "explorer_go_scanner_btn",
                    onAction = { onNavigate(NfcXDestination.SCANNER) }
                )
            } else {
                val chip = report.chipIdentification
                CyberPanel(
                    title = chip.chipDisplayName,
                    subtitle = "${chip.manufacturer} • ${chip.forumType.label}",
                    icon = Icons.Default.VerifiedUser,
                    trailing = { ConfidencePill(chip.confidence, chip.confidenceScore) }
                ) {
                    KeyValueTelemetryRow(
                        "Protocol Confirmation",
                        if (chip.isConfirmedGenuine) {
                            "Hardware-Confirmed Protocol Response (ECC READ_SIG required for silicon authenticity)"
                        } else {
                            "Probable Family Match (Do Not Assume Genuine)"
                        }
                    )
                    KeyValueTelemetryRow("UID", report.uidHex, monoValue = true)
                    KeyValueTelemetryRow("ATQA / SAK", "${chip.atqaHex ?: "N/A"} / ${chip.sakHex ?: "N/A"}", monoValue = true)
                    KeyValueTelemetryRow("GET_VERSION", chip.getVersionHex ?: "Not returned", monoValue = true)
                    KeyValueTelemetryRow("Total / Accessible", "${chip.totalCapacityBytes ?: "?"} B / ${chip.accessibleMemoryBytes} B", monoValue = true)

                    if (chip.decodedProtocolDetails.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Decoded Protocol Parameters:",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.secondary
                        )
                        chip.decodedProtocolDetails.forEach { (k, v) ->
                            KeyValueTelemetryRow(k, v, monoValue = true)
                        }
                    }

                    val breakdown = chip.confidenceBreakdown
                    if (breakdown.signals.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Confidence Score Breakdown (Base ${breakdown.baseProtocolPoints} + HW ${breakdown.hardwareSignaturePoints} + Consistency ${breakdown.consistencyPoints} + Penalty ${breakdown.anomalyPenaltyPoints} = ${breakdown.finalScore}%):",
                            style = MaterialTheme.typography.titleSmall,
                            color = if (breakdown.hasAnomalyFlags) AmberWarning else MaterialTheme.colorScheme.tertiary
                        )
                    }

                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "Why NFC-X Classified This Tag:",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Spacer(Modifier.height(4.dp))
                    chip.evidenceReasons.forEach { reason ->
                        Text(
                            text = "• $reason",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(vertical = 2.dp)
                        )
                    }

                    if (chip.supportedCommands.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = "Supported Documented Commands:",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Spacer(Modifier.height(6.dp))
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            chip.supportedCommands.forEach { cmd ->
                                StatusPill(label = cmd, color = MaterialTheme.colorScheme.secondary, showDot = false)
                            }
                        }
                    }
                }
            }
        }

        // 2. Authorized NFC Tag Management Studio
        item {
            CyberPanel(
                title = "NFC Tag Management Studio",
                subtitle = "Authorized NDEF writing, formatting, password setup & lock configuration",
                icon = Icons.Default.EditNote,
                accentColor = if (uiState.settings.readOnlySafeMode) MaterialTheme.colorScheme.primary else AmberWarning
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (uiState.settings.readOnlySafeMode) "Read-Only Lock Active" else "Authorized Write Mode Enabled",
                            style = MaterialTheme.typography.titleSmall,
                            color = if (uiState.settings.readOnlySafeMode) MaterialTheme.colorScheme.tertiary else AmberWarning
                        )
                        Text(
                            text = "Turn off Read-Only Safe Mode to arm write operations on tags you own.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = !uiState.settings.readOnlySafeMode,
                        onCheckedChange = { writeEnabled -> onToggleReadOnly(!writeEnabled) },
                        modifier = Modifier.testTag("explorer_write_mode_switch")
                    )
                }

                uiState.pendingWriteAction?.let { pending ->
                    Spacer(Modifier.height(10.dp))
                    Surface(
                        color = AmberContainerDark,
                        shape = MaterialTheme.shapes.medium,
                        border = BorderStroke(1.dp, AmberWarning)
                    ) {
                        Column(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
                            Text(
                                text = "ARMED FOR NEXT TAG TAP: ${pending.label}",
                                style = MaterialTheme.typography.titleSmall,
                                color = AmberWarning
                            )
                            Text(
                                text = "Hold your authorized NFC tag against the back antenna to run pre-validation, write, and post-verification.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Spacer(Modifier.height(8.dp))
                            OutlinedButton(
                                onClick = onCancelPendingWrite,
                                modifier = Modifier.testTag("cancel_armed_write_btn")
                            ) {
                                Text("Cancel Armed Write")
                            }
                        }
                    }
                }

                Spacer(Modifier.height(12.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    TagWriteMode.entries.forEach { mode ->
                        FilterChip(
                            selected = uiState.selectedWriteMode == mode,
                            onClick = { onSelectWriteMode(mode) },
                            label = { Text(mode.label) },
                            modifier = Modifier.testTag("write_mode_${mode.name.lowercase()}")
                        )
                    }
                }

                Spacer(Modifier.height(12.dp))
                val writesAllowed = !uiState.settings.readOnlySafeMode

                when (uiState.selectedWriteMode) {
                    TagWriteMode.TEXT -> {
                        OutlinedTextField(
                            value = textPayload,
                            onValueChange = { textPayload = it },
                            label = { Text("NDEF Text Payload") },
                            placeholder = { Text("Asset ID, label, or note") },
                            modifier = Modifier.fillMaxWidth().testTag("write_text_input")
                        )
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = { onArmWriteAction(PendingTagWriteAction.WriteText(textPayload)) },
                            enabled = writesAllowed && textPayload.isNotBlank(),
                            modifier = Modifier.fillMaxWidth().testTag("arm_write_text_btn")
                        ) { Text("Arm Text Write (With Verification)") }
                    }

                    TagWriteMode.URI -> {
                        OutlinedTextField(
                            value = uriPayload,
                            onValueChange = { uriPayload = it },
                            label = { Text("Website / URI (https://, http://, tel:, mailto:)") },
                            modifier = Modifier.fillMaxWidth().testTag("write_uri_input")
                        )
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = { onArmWriteAction(PendingTagWriteAction.WriteUri(uriPayload)) },
                            enabled = writesAllowed && uriPayload.length > 8,
                            modifier = Modifier.fillMaxWidth().testTag("arm_write_uri_btn")
                        ) { Text("Arm URI Write") }
                    }

                    TagWriteMode.CONTACT_VCARD -> {
                        OutlinedTextField(
                            value = contactName,
                            onValueChange = { contactName = it },
                            label = { Text("Full Name") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(
                            value = contactPhone,
                            onValueChange = { contactPhone = it },
                            label = { Text("Phone Number") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(
                            value = contactEmail,
                            onValueChange = { contactEmail = it },
                            label = { Text("Email Address") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = {
                                onArmWriteAction(
                                    PendingTagWriteAction.WriteContact(contactName, contactPhone, contactEmail)
                                )
                            },
                            enabled = writesAllowed && contactName.isNotBlank(),
                            modifier = Modifier.fillMaxWidth().testTag("arm_write_contact_btn")
                        ) { Text("Arm vCard Contact Write") }
                    }

                    TagWriteMode.WIFI_CONFIG -> {
                        OutlinedTextField(
                            value = wifiSsid,
                            onValueChange = { wifiSsid = it },
                            label = { Text("Wi-Fi SSID") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("Open Network (No Passphrase)", style = MaterialTheme.typography.bodyMedium)
                            Switch(checked = wifiOpen, onCheckedChange = { wifiOpen = it })
                        }
                        if (!wifiOpen) {
                            OutlinedTextField(
                                value = wifiPass,
                                onValueChange = { wifiPass = it },
                                label = { Text("WPA2 Passphrase (Never Stored in History)") },
                                visualTransformation = PasswordVisualTransformation(),
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = {
                                onArmWriteAction(PendingTagWriteAction.WriteWifi(wifiSsid, wifiPass, wifiOpen))
                            },
                            enabled = writesAllowed && wifiSsid.isNotBlank(),
                            modifier = Modifier.fillMaxWidth().testTag("arm_write_wifi_btn")
                        ) { Text("Arm Wi-Fi WSC Write") }
                    }

                    TagWriteMode.APP_LAUNCH -> {
                        OutlinedTextField(
                            value = appPackage,
                            onValueChange = { appPackage = it },
                            label = { Text("Android Package Name (AAR)") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = { onArmWriteAction(PendingTagWriteAction.WriteAppLaunch(appPackage)) },
                            enabled = writesAllowed && appPackage.contains("."),
                            modifier = Modifier.fillMaxWidth().testTag("arm_write_aar_btn")
                        ) { Text("Arm Android App Launch Record") }
                    }

                    TagWriteMode.FORMAT_TAG -> {
                        Text(
                            text = "Formats supported tags to an empty NFC Forum NDEF container. Existing user NDEF data will be overwritten.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = {
                                pendingDestructiveConfirmation =
                                    "Formatting overwrites existing NDEF payload data on the target tag." to PendingTagWriteAction.FormatEmpty
                            },
                            enabled = writesAllowed,
                            colors = ButtonDefaults.buttonColors(containerColor = AmberWarning, contentColor = MaterialTheme.colorScheme.onPrimary),
                            modifier = Modifier.fillMaxWidth().testTag("arm_format_tag_btn")
                        ) { Text("Format Tag to Empty NDEF") }
                    }

                    TagWriteMode.NTAG_PASSWORD -> {
                        Text(
                            text = "Documented NTAG213/215/216 password configuration. Credentials are never logged or saved in scan history—record them in your own secure password manager before writing.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(
                            value = ntagPwdHex,
                            onValueChange = { if (it.length <= 8) ntagPwdHex = it.uppercase() },
                            label = { Text("32-bit PWD (8 Hex Chars)") },
                            visualTransformation = PasswordVisualTransformation(),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = ntagPackHex,
                                onValueChange = { if (it.length <= 4) ntagPackHex = it.uppercase() },
                                label = { Text("16-bit PACK (4 Hex)") },
                                modifier = Modifier.weight(1f)
                            )
                            OutlinedTextField(
                                value = ntagAuth0,
                                onValueChange = { ntagAuth0 = it.filter(Char::isDigit) },
                                label = { Text("AUTH0 Start Page") },
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("Protect Reads + Writes (PROT=1)", style = MaterialTheme.typography.bodyMedium)
                            Switch(checked = ntagProtectReads, onCheckedChange = { ntagProtectReads = it })
                        }
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = {
                                val auth0Num = ntagAuth0.toIntOrNull() ?: 16
                                pendingDestructiveConfirmation =
                                    "This writes a 32-bit PWD, 16-bit PACK, and sets AUTH0=Page $auth0Num on a confirmed NXP NTAG21x tag. If you lose this password, NXP provides no backdoor to recover it." to
                                        PendingTagWriteAction.ConfigureNtagPassword(ntagPwdHex, ntagPackHex, auth0Num, ntagProtectReads)
                            },
                            enabled = writesAllowed && ntagPwdHex.length == 8 && ntagPackHex.length == 4,
                            colors = ButtonDefaults.buttonColors(containerColor = AmberWarning, contentColor = MaterialTheme.colorScheme.onPrimary),
                            modifier = Modifier.fillMaxWidth().testTag("arm_ntag_pwd_btn")
                        ) { Text("Configure NTAG21x Password") }
                    }

                    TagWriteMode.MAKE_READ_ONLY -> {
                        Text(
                            text = "PERMANENT IRREVERSIBLE OPERATION: Blows hardware lock bits via Ndef.makeReadOnly(). Once locked, this tag can never be rewritten.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = {
                                pendingDestructiveConfirmation =
                                    "PERMANENT HARDWARE LOCK: Making an NFC tag read-only blows one-time programmable lock bits and CANNOT be undone. Verify your NDEF payload before continuing." to
                                        PendingTagWriteAction.MakeReadOnly
                            },
                            enabled = writesAllowed,
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                            modifier = Modifier.fillMaxWidth().testTag("arm_lock_readonly_btn")
                        ) { Text("Lock Tag Permanently Read-Only") }
                    }
                }

                uiState.lastOperationResult?.let { op ->
                    Spacer(Modifier.height(12.dp))
                    val outcomeColor = when (op.outcome) {
                        TagOperationOutcome.COMPLETE_SUCCESS -> MaterialTheme.colorScheme.tertiary
                        TagOperationOutcome.PARTIAL_CONFIGURATION -> AmberWarning
                        TagOperationOutcome.ABORTED_BEFORE_WRITE,
                        TagOperationOutcome.FAILED -> MaterialTheme.colorScheme.error
                    }
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = MaterialTheme.shapes.medium,
                        border = BorderStroke(1.dp, outcomeColor),
                        modifier = Modifier.testTag("last_operation_result_card")
                    ) {
                        Column(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
                            Text(
                                text = "${op.outcome.label.uppercase()}: ${op.operationName}",
                                style = MaterialTheme.typography.titleSmall,
                                color = outcomeColor
                            )
                            Text(op.preValidationSummary, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(op.postVerificationSummary, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
                            if (op.completedSteps.isNotEmpty()) {
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = "Completed steps: ${op.completedSteps.joinToString(" -> ")}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            op.failedStep?.let { failed ->
                                Text(
                                    text = "Stopped at: $failed",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = outcomeColor
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
