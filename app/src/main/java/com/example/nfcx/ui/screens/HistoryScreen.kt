package com.example.nfcx.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import com.example.nfcx.ui.components.CyberPanel
import com.example.nfcx.ui.components.DestructiveOperationDialog
import com.example.nfcx.ui.components.EmptyTagStateCard
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.navigation.NfcXDestination
import com.example.nfcx.ui.viewmodel.NfcXUiState
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun HistoryScreen(
    uiState: NfcXUiState,
    onLoadItem: (String) -> Unit,
    onCompareItem: (String) -> Unit,
    onDeleteItem: (String) -> Unit,
    onClearAll: () -> Unit,
    onRequestImportJson: () -> Unit,
    onNavigate: (NfcXDestination) -> Unit
) {
    var searchQuery by remember { mutableStateOf("") }
    var showClearDialog by remember { mutableStateOf(false) }

    if (showClearDialog) {
        DestructiveOperationDialog(
            title = "Delete All Scan History?",
            warningBody = "This permanently removes all ${uiState.historyItems.size} locally stored encrypted diagnostic reports.",
            confirmLabel = "Delete All",
            onConfirm = {
                showClearDialog = false
                onClearAll()
            },
            onDismiss = { showClearDialog = false }
        )
    }

    val filtered = remember(uiState.historyItems, searchQuery) {
        if (searchQuery.isBlank()) uiState.historyItems
        else uiState.historyItems.filter {
            it.chipDisplayName.contains(searchQuery, ignoreCase = true) ||
                it.uidDisplay.contains(searchQuery, ignoreCase = true) ||
                it.technologySummary.contains(searchQuery, ignoreCase = true) ||
                it.securitySummaryText.contains(searchQuery, ignoreCase = true)
        }
    }
    val formatter = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("history_screen"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            CyberPanel(
                title = "Encrypted Local Scan History",
                subtitle = "No passwords, secret keys, or auth credentials are ever stored",
                icon = Icons.Default.History,
                trailing = {
                    StatusPill(
                        label = "${uiState.historyItems.size} SAVED",
                        color = MaterialTheme.colorScheme.primary,
                        showDot = false
                    )
                }
            ) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    label = { Text("Search by chip, UID, technology, or security status") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().testTag("history_search_input")
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = onRequestImportJson,
                        modifier = Modifier.weight(1f).testTag("history_import_json_btn")
                    ) {
                        Icon(Icons.Default.UploadFile, contentDescription = null)
                        Spacer(Modifier.padding(2.dp))
                        Text("Import JSON")
                    }
                    if (uiState.historyItems.isNotEmpty()) {
                        OutlinedButton(
                            onClick = { showClearDialog = true },
                            modifier = Modifier.weight(1f).testTag("history_clear_all_btn")
                        ) {
                            Text("Clear All")
                        }
                    }
                }
            }
        }

        if (filtered.isEmpty()) {
            item {
                EmptyTagStateCard(
                    icon = Icons.Default.History,
                    title = if (searchQuery.isBlank()) "No Saved Scans Yet" else "No Matching Scans",
                    description = "Scan a tag or run a Developer Simulation profile to save encrypted diagnostic history locally on this device.",
                    actionLabel = "Open Scanner",
                    actionTestTag = "history_empty_scanner_btn",
                    onAction = { onNavigate(NfcXDestination.SCANNER) }
                )
            }
        } else {
            items(filtered, key = { it.id }) { item ->
                Surface(
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(14.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = item.chipDisplayName,
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = "UID: ${item.uidDisplay} • ${formatter.format(Date(item.timestampMillis))}",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                            IconButton(
                                onClick = { onDeleteItem(item.id) },
                                modifier = Modifier.testTag("delete_history_${item.id}")
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Delete,
                                    contentDescription = "Delete scan record",
                                    tint = MaterialTheme.colorScheme.error
                                )
                            }
                        }

                        Spacer(Modifier.height(6.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            StatusPill(label = item.confidenceLabel, color = MaterialTheme.colorScheme.tertiary, showDot = false)
                            if (item.isEncrypted) {
                                StatusPill(label = "AES-GCM", color = MaterialTheme.colorScheme.secondary, showDot = false)
                            }
                            if (item.isSimulated) {
                                StatusPill(label = "SIM", color = AmberWarning, showDot = false)
                            }
                        }

                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "Memory: ${item.accessibleMemorySummary} • NDEF: ${item.ndefSummaryText}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = "Security: ${item.securitySummaryText} • Diagnostics: ${item.diagnosticsPassCount}/${item.diagnosticsTotalCount} PASS • ${item.readerType}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        Spacer(Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = {
                                    onLoadItem(item.id)
                                    onNavigate(NfcXDestination.MEMORY_STUDIO)
                                },
                                modifier = Modifier.weight(1f).testTag("load_history_${item.id}")
                            ) { Text("Inspect") }
                            OutlinedButton(
                                onClick = {
                                    onCompareItem(item.id)
                                    onNavigate(NfcXDestination.MEMORY_STUDIO)
                                },
                                modifier = Modifier.weight(1f).testTag("compare_history_${item.id}")
                            ) { Text("Compare") }
                        }
                    }
                }
            }
        }
    }
}
