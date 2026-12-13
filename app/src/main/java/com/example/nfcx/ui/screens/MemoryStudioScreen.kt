package com.example.nfcx.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.CompareArrows
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.nfcx.domain.model.MemoryAccessState
import com.example.nfcx.domain.model.MemoryPage
import com.example.nfcx.domain.model.MemorySectionType
import com.example.nfcx.security.ReportExporter
import com.example.nfcx.ui.components.CyberPanel
import com.example.nfcx.ui.components.EmptyTagStateCard
import com.example.nfcx.ui.components.KeyValueTelemetryRow
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.navigation.NfcXDestination
import com.example.nfcx.ui.viewmodel.NfcXUiState
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.JetBrainsMonoFontFamily

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MemoryStudioScreen(
    uiState: NfcXUiState,
    onExport: (ReportExporter.ExportFormat) -> Unit,
    onClearComparison: () -> Unit,
    onNavigate: (NfcXDestination) -> Unit
) {
    val report = uiState.activeReport
    var selectedFilter by remember { mutableStateOf("ALL") }
    var selectedPageIndex by remember { mutableStateOf<Int?>(null) }

    if (report == null) {
        Box(modifier = Modifier.fillMaxSize().padding(16.dp)) {
            EmptyTagStateCard(
                icon = Icons.Default.Memory,
                title = "Memory Analysis Studio Ready",
                description = "Scan an NFC tag or load a scan from History to inspect page/block layouts, hex & ASCII dumps, lock bits, scan diffs, and export JSON/CSV/PDF reports.",
                actionLabel = "Open Scanner",
                actionTestTag = "memory_open_scanner_btn",
                onAction = { onNavigate(NfcXDestination.SCANNER) }
            )
        }
        return
    }

    val layout = report.memoryLayout
    val filteredPages = remember(layout.pages, selectedFilter) {
        when (selectedFilter) {
            "READABLE" -> layout.pages.filter { it.hexBytes != null }
            "LOCKED" -> layout.pages.filter {
                it.writeState == MemoryAccessState.PERMANENTLY_LOCKED ||
                    it.writeState == MemoryAccessState.PASSWORD_PROTECTED ||
                    it.readState == MemoryAccessState.PROTECTED_UNREADABLE
            }
            "SYSTEM" -> layout.pages.filter { it.sectionType != MemorySectionType.USER_MEMORY }
            else -> layout.pages
        }
    }

    val selectedPage = layout.pages.firstOrNull { it.index == selectedPageIndex }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("memory_studio_screen"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Capacity & Export Header
        item {
            CyberPanel(
                title = "Memory Layout — ${report.chipIdentification.chipDisplayName}",
                subtitle = layout.lockSummary,
                icon = Icons.Default.Memory
            ) {
                KeyValueTelemetryRow("Total Pages / Blocks", "${layout.totalPages} (${layout.pageSizeBytes} B/page)", monoValue = true)
                KeyValueTelemetryRow("Accessible Memory", "${layout.accessibleBytes} B / ${layout.totalCapacityBytes ?: "?"} B", monoValue = true)
                KeyValueTelemetryRow("Inaccessible / Write-Only", "${layout.inaccessiblePagesCount} page(s)", monoValue = true)
                Spacer(Modifier.height(6.dp))
                Text(
                    text = layout.transparencyNotice,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { onExport(ReportExporter.ExportFormat.JSON) },
                        modifier = Modifier.weight(1f).testTag("export_json_btn")
                    ) { Text("JSON") }
                    OutlinedButton(
                        onClick = { onExport(ReportExporter.ExportFormat.CSV) },
                        modifier = Modifier.weight(1f).testTag("export_csv_btn")
                    ) { Text("CSV") }
                    Button(
                        onClick = { onExport(ReportExporter.ExportFormat.PDF) },
                        modifier = Modifier.weight(1f).testTag("export_pdf_btn")
                    ) { Text("PDF") }
                }
            }
        }

        // 2. Visual Memory Map Heatmap
        item {
            CyberPanel(
                title = "Visual Memory Map",
                subtitle = "Tap any cell to inspect exact permissions & annotation",
                icon = Icons.Default.Download,
                accentColor = MaterialTheme.colorScheme.secondary
            ) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    layout.pages.take(144).forEach { page ->
                        val cellColor = sectionColor(page)
                        val isSelected = page.index == selectedPageIndex
                        Box(
                            modifier = Modifier
                                .size(24.dp)
                                .clip(RoundedCornerShape(4.dp))
                                .background(cellColor.copy(alpha = if (page.hexBytes != null) 0.28f else 0.12f))
                                .border(
                                    width = if (isSelected) 2.dp else 1.dp,
                                    color = if (isSelected) MaterialTheme.colorScheme.onSurface else cellColor.copy(alpha = 0.7f),
                                    shape = RoundedCornerShape(4.dp)
                                )
                                .clickable { selectedPageIndex = page.index },
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = page.index.toString(),
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = cellColor
                            )
                        }
                    }
                }
                if (layout.pages.size > 144) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Showing first 144 cells in visual grid; full ${layout.pages.size} pages listed below.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                selectedPage?.let { p ->
                    Spacer(Modifier.height(10.dp))
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = MaterialTheme.shapes.medium,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary)
                    ) {
                        Column(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
                            Text(
                                text = "Page ${p.index} (Offset 0x${p.byteOffset.toString(16).uppercase().padStart(3, '0')}) — ${p.sectionType.label}",
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Text("HEX: ${p.hexBytes ?: "[INACCESSIBLE]"}  |  ASCII: ${p.asciiPreview}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurface)
                            Text("Read: ${p.readState.label} • Write: ${p.writeState.label}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(p.annotation, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }

        // 3. Authorized Scan Comparison Diff
        item {
            CyberPanel(
                title = "Authorized Scan Comparison",
                subtitle = if (uiState.comparisonReport == null) {
                    "Select any saved scan in History -> Compare to diff memory pages"
                } else {
                    "Baseline: ${uiState.comparisonReport.chipIdentification.chipDisplayName} (${uiState.memoryDiffs.size} diff(s))"
                },
                icon = Icons.AutoMirrored.Filled.CompareArrows,
                accentColor = MaterialTheme.colorScheme.tertiary,
                trailing = {
                    if (uiState.comparisonReport != null) {
                        OutlinedButton(onClick = onClearComparison) { Text("Clear") }
                    } else {
                        OutlinedButton(onClick = { onNavigate(NfcXDestination.HISTORY) }) { Text("Pick Baseline") }
                    }
                }
            ) {
                if (uiState.comparisonReport != null) {
                    if (uiState.memoryDiffs.isEmpty()) {
                        Text(
                            text = "No byte differences detected between baseline and active scan.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.tertiary
                        )
                    } else {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            uiState.memoryDiffs.take(15).forEach { diff ->
                                Surface(
                                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                    shape = MaterialTheme.shapes.small
                                ) {
                                    Column(modifier = Modifier.fillMaxWidth().padding(8.dp)) {
                                        Text(
                                            text = "Page ${diff.pageIndex} (${diff.sectionLabel}) — ${diff.changeSummary}",
                                            style = MaterialTheme.typography.labelMedium,
                                            color = AmberWarning
                                        )
                                        Text(
                                            text = "BASE: ${diff.baselineHex}\nCURR: ${diff.comparedHex}",
                                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4. Filter Bar for Hex & ASCII Page Table
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("ALL" to "All", "READABLE" to "Readable", "LOCKED" to "Protected", "SYSTEM" to "System/Lock").forEach { (key, label) ->
                    FilterChip(
                        selected = selectedFilter == key,
                        onClick = { selectedFilter = key },
                        label = { Text(label) },
                        modifier = Modifier.testTag("memory_filter_${key.lowercase()}")
                    )
                }
            }
        }

        // 5. Page/Block Hex & ASCII Rows
        items(filteredPages, key = { it.index }) { page ->
            val accent = sectionColor(page)
            Surface(
                shape = MaterialTheme.shapes.small,
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.6f))
            ) {
                Column(modifier = Modifier.fillMaxWidth().padding(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "P${page.index.toString().padStart(3, '0')} [0x${page.byteOffset.toString(16).uppercase().padStart(3, '0')}]",
                            style = MaterialTheme.typography.labelMedium.copy(
                                fontFamily = JetBrainsMonoFontFamily,
                                fontWeight = FontWeight.Bold
                            ),
                            color = accent
                        )
                        StatusPill(label = page.writeState.label, color = accent, showDot = false)
                    }
                    Spacer(Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = page.hexBytes ?: "[PROTECTED / INACCESSIBLE]",
                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = if (page.hexBytes != null) MaterialTheme.colorScheme.onSurface else AmberWarning
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = page.asciiPreview,
                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Text(
                        text = "${page.sectionType.label} • ${page.annotation}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun sectionColor(page: MemoryPage): Color = when {
    page.readState == MemoryAccessState.PROTECTED_UNREADABLE ||
        page.readState == MemoryAccessState.WRITE_ONLY -> MaterialTheme.colorScheme.error
    page.writeState == MemoryAccessState.PERMANENTLY_LOCKED -> AmberWarning
    page.sectionType == MemorySectionType.CONFIG_PAGE ||
        page.sectionType == MemorySectionType.LOCK_BYTES ||
        page.sectionType == MemorySectionType.DYNAMIC_LOCK -> MaterialTheme.colorScheme.secondary
    page.sectionType == MemorySectionType.UID_MANUFACTURER ||
        page.sectionType == MemorySectionType.CAPABILITY_CONTAINER -> MaterialTheme.colorScheme.tertiary
    else -> MaterialTheme.colorScheme.primary
}
