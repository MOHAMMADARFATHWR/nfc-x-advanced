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
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MenuBook
import androidx.compose.material.icons.filled.Science
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.nfcx.data.protocol.ProtocolKnowledgeBase
import com.example.nfcx.nfc.ApduEngine
import com.example.nfcx.ui.components.CyberPanel
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.viewmodel.NfcXUiState
import com.example.ui.theme.JetBrainsMonoFontFamily

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ProtocolLabScreen(
    uiState: NfcXUiState,
    apduEngine: ApduEngine,
    onExecuteApdu: (name: String, hex: String, allowSimFallback: Boolean) -> Unit,
    onClearApduLog: () -> Unit
) {
    var selectedCategory by remember { mutableStateOf("All") }
    var customApduHex by remember { mutableStateOf("00 A4 04 00 07 D2 76 00 00 85 01 01 00") }
    var selectedPresetName by remember { mutableStateOf("Select NFC Forum NDEF Application") }

    val filteredArticles = remember(selectedCategory) {
        if (selectedCategory == "All") ProtocolKnowledgeBase.articles
        else ProtocolKnowledgeBase.articles.filter { it.category == selectedCategory }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("protocol_lab_screen"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Safe APDU Inspection Viewer
        item {
            CyberPanel(
                title = "Safe ISO 7816-4 APDU Inspector",
                subtitle = "Strict default-deny read-only allowlist (CLA/INS/P1/P2 + Case 1–4 length validation)",
                icon = Icons.Default.Terminal,
                accentColor = MaterialTheme.colorScheme.primary
            ) {
                Text(
                    text = "Preset Documented Read-Only Commands:",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(Modifier.height(6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    apduEngine.safeReadOnlyPresets.forEach { preset ->
                        FilterChip(
                            selected = customApduHex.equals(preset.hexCommand, ignoreCase = true),
                            onClick = {
                                customApduHex = preset.hexCommand
                                selectedPresetName = preset.name
                            },
                            label = { Text(preset.name.take(26)) },
                            modifier = Modifier.testTag("apdu_preset_${preset.id}")
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = customApduHex,
                    onValueChange = {
                        customApduHex = it.uppercase()
                        selectedPresetName = "Custom Read-Only APDU"
                    },
                    label = { Text("Command APDU Hex (CLA INS P1 P2 [Lc] [Data] [Le])") },
                    textStyle = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                    modifier = Modifier.fillMaxWidth().testTag("apdu_hex_input")
                )
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { onExecuteApdu(selectedPresetName, customApduHex, true) },
                        modifier = Modifier.weight(1f).testTag("apdu_send_btn")
                    ) {
                        Text("Inspect / Send APDU")
                    }
                    if (uiState.apduLog.isNotEmpty()) {
                        OutlinedButton(onClick = onClearApduLog) { Text("Clear Log") }
                    }
                }

                if (uiState.apduLog.isNotEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        uiState.apduLog.take(6).forEach { entry ->
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                shape = MaterialTheme.shapes.medium,
                                border = BorderStroke(
                                    1.dp,
                                    if (entry.statusWord.isSuccess) MaterialTheme.colorScheme.tertiary.copy(alpha = 0.6f)
                                    else MaterialTheme.colorScheme.error.copy(alpha = 0.6f)
                                )
                            ) {
                                Column(modifier = Modifier.fillMaxWidth().padding(10.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = entry.commandName,
                                            style = MaterialTheme.typography.titleSmall,
                                            color = MaterialTheme.colorScheme.onSurface,
                                            modifier = Modifier.weight(1f)
                                        )
                                        StatusPill(
                                            label = "SW ${entry.statusWord.code}",
                                            color = if (entry.statusWord.isSuccess) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.error,
                                            showDot = false
                                        )
                                    }
                                    Text(
                                        text = "CLA=${entry.claHex} INS=${entry.insHex} P1=${entry.p1Hex} P2=${entry.p2Hex} • ${entry.responseTimeMs} ms",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    Text(
                                        text = "CMD: ${entry.commandHex}",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Text(
                                        text = "RSP: ${entry.responseDataHex}",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Text(
                                        text = "${entry.statusWord.meaning} (${entry.transportNote})",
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

        // 2. Educational Protocol Research Categories
        item {
            CyberPanel(
                title = "Protocol Research Curriculum",
                subtitle = "ISO 14443 • ISO 15693 • RF Modulation • NDEF • Cryptography",
                icon = Icons.Default.Science,
                accentColor = MaterialTheme.colorScheme.secondary
            ) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    ProtocolKnowledgeBase.categories.forEach { cat ->
                        FilterChip(
                            selected = selectedCategory == cat,
                            onClick = { selectedCategory = cat },
                            label = { Text(cat) },
                            modifier = Modifier.testTag("protocol_cat_${cat.lowercase().replace(" ", "_")}")
                        )
                    }
                }
            }
        }

        // 3. Protocol Articles
        items(filteredArticles, key = { it.id }) { article ->
            CyberPanel(
                title = article.title,
                subtitle = "${article.category} • ${article.standardRef}",
                icon = Icons.Default.MenuBook
            ) {
                Text(
                    text = article.summary,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(Modifier.height(8.dp))
                Surface(
                    color = MaterialTheme.colorScheme.background,
                    shape = MaterialTheme.shapes.small,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                ) {
                    Text(
                        text = article.frameStructure,
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.fillMaxWidth().padding(10.dp)
                    )
                }
                Spacer(Modifier.height(8.dp))
                article.keyConcepts.forEach { point ->
                    Text(
                        text = "• $point",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 2.dp)
                    )
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Security Architecture Note: ${article.securityNotes}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.tertiary
                )
            }
        }
    }
}
