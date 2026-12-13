package com.example.nfcx.ui.screens

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bluetooth
import androidx.compose.material.icons.filled.Refresh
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.nfcx.domain.model.ReaderCompatibilityStatus
import com.example.nfcx.domain.model.ReaderConnectionType
import com.example.nfcx.ui.components.CyberPanel
import com.example.nfcx.ui.components.KeyValueTelemetryRow
import com.example.nfcx.ui.components.StatusPill
import com.example.nfcx.ui.viewmodel.NfcXUiState
import com.example.ui.theme.AmberWarning

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HardwareLabScreen(
    uiState: NfcXUiState,
    onRefreshHardware: () -> Unit,
    onRequestUsbPermissions: () -> Unit,
    onProbeReader: (String) -> Unit
) {
    val bluetoothPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) {
        onRefreshHardware()
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("hardware_lab_screen"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Hardware Lab Banner
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.extraLarge,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.5f)),
                color = MaterialTheme.colorScheme.surfaceContainer
            ) {
                Box(modifier = Modifier.fillMaxWidth().height(172.dp)) {
                    Image(
                        painter = painterResource(id = R.drawable.img_hardware_lab_1797161604013),
                        contentDescription = stringResource(R.string.cd_hardware_lab_hero),
                        contentScale = ContentScale.Crop,
                        modifier = Modifier.fillMaxSize()
                    )
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(
                                Brush.verticalGradient(
                                    colors = listOf(
                                        Color.Transparent,
                                        MaterialTheme.colorScheme.background.copy(alpha = 0.92f)
                                    )
                                )
                            )
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(16.dp),
                        verticalArrangement = Arrangement.Bottom
                    ) {
                        StatusPill(
                            label = "EXPERIMENTAL — MULTI-DEVICE VALIDATION PENDING",
                            color = AmberWarning,
                            showDot = false
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "External NFC Hardware Lab",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "USB OTG CCID & PN532 HSU (Experimental) • Proxmark3 NG & BLE GATT (Planned Roadmap)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // 2. Host Bus Status & Discovery Controls
        item {
            CyberPanel(
                title = "Android Host Interfaces",
                subtitle = "Experimental transports • Lifecycle: Detected -> Permitted -> Protocol Init -> Operational",
                icon = Icons.Default.Usb
            ) {
                Text(
                    text = "External USB OTG readers vary significantly across Android OEMs and often require a powered USB hub. USB CCID and PN532 HSU transports are experimental until multi-device hardware testing is completed; Proxmark3 CDC-NG framing is roadmap-only.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(8.dp))
                KeyValueTelemetryRow("USB Host (OTG) Support", if (uiState.usbHostSupported) "Supported" else "Not Present")
                KeyValueTelemetryRow("Bluetooth Reader Permission", if (uiState.bluetoothPermissionGranted) "Granted" else "Not Requested")
                KeyValueTelemetryRow("Attached External Readers", uiState.externalReaders.count { it.isCurrentlyAttached }.toString(), monoValue = true)
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onRefreshHardware,
                        modifier = Modifier.weight(1f).testTag("hardware_refresh_btn")
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = null)
                        Spacer(Modifier.width(6.dp))
                        Text("Scan Buses")
                    }
                    OutlinedButton(
                        onClick = onRequestUsbPermissions,
                        modifier = Modifier.weight(1f).testTag("hardware_usb_perm_btn")
                    ) {
                        Text("USB OTG Auth")
                    }
                }
                if (!uiState.bluetoothPermissionGranted && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = {
                            bluetoothPermissionLauncher.launch(
                                arrayOf(
                                    Manifest.permission.BLUETOOTH_CONNECT,
                                    Manifest.permission.BLUETOOTH_SCAN
                                )
                            )
                        },
                        modifier = Modifier.fillMaxWidth().testTag("hardware_bt_perm_btn")
                    ) {
                        Icon(Icons.Default.Bluetooth, contentDescription = null)
                        Spacer(Modifier.width(6.dp))
                        Text("Grant Bluetooth Reader Permission")
                    }
                }
            }
        }

        // 3. Reader Cards (Live Attached + Compatibility Matrix)
        items(uiState.externalReaders, key = { it.id }) { reader ->
            val statusColor = when (reader.compatibilityStatus) {
                ReaderCompatibilityStatus.OPERATIONAL -> MaterialTheme.colorScheme.tertiary
                ReaderCompatibilityStatus.PROTOCOL_INITIALIZED -> MaterialTheme.colorScheme.primary
                ReaderCompatibilityStatus.PERMISSION_GRANTED -> MaterialTheme.colorScheme.secondary
                ReaderCompatibilityStatus.DETECTED -> AmberWarning
                ReaderCompatibilityStatus.NOT_CONNECTED -> MaterialTheme.colorScheme.onSurfaceVariant
                ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST -> MaterialTheme.colorScheme.error
            }
            CyberPanel(
                title = reader.name,
                subtitle = "${reader.modelFamily} • ${reader.connectionType.label}",
                icon = if (reader.connectionType == ReaderConnectionType.BLUETOOTH_BLE) Icons.Default.Bluetooth else Icons.Default.Usb,
                accentColor = if (reader.isCurrentlyAttached) statusColor else MaterialTheme.colorScheme.secondary,
                trailing = {
                    StatusPill(label = reader.compatibilityStatus.label, color = statusColor)
                }
            ) {
                if (reader.isCurrentlyAttached) {
                    val activeStage = when (reader.compatibilityStatus) {
                        ReaderCompatibilityStatus.DETECTED -> 1
                        ReaderCompatibilityStatus.PERMISSION_GRANTED -> 2
                        ReaderCompatibilityStatus.PROTOCOL_INITIALIZED -> 3
                        ReaderCompatibilityStatus.OPERATIONAL -> 4
                        else -> 0
                    }
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf(
                            1 to "1. Detected",
                            2 to "2. Permitted",
                            3 to "3. Protocol Init",
                            4 to "4. Operational"
                        ).forEach { (step, label) ->
                            StatusPill(
                                label = label,
                                color = if (activeStage >= step) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.outline,
                                showDot = activeStage >= step
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                }

                if (reader.vendorIdHex != null || reader.productIdHex != null) {
                    KeyValueTelemetryRow("USB VID / PID", "${reader.vendorIdHex ?: "-"} / ${reader.productIdHex ?: "-"}", monoValue = true)
                }
                KeyValueTelemetryRow("Transport / Firmware", reader.firmwareInfo)
                Spacer(Modifier.height(6.dp))
                Text(
                    text = reader.compatibilityNotes,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (reader.isCurrentlyAttached) {
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = { onProbeReader(reader.id) },
                        enabled = !uiState.isBusy && reader.compatibilityStatus != ReaderCompatibilityStatus.DETECTED,
                        modifier = Modifier.fillMaxWidth().testTag("probe_reader_${reader.id}")
                    ) {
                        Text(
                            if (reader.compatibilityStatus == ReaderCompatibilityStatus.DETECTED) {
                                "Grant USB Permission First"
                            } else {
                                "Initialize Protocol / Probe Reader"
                            }
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    reader.supportedOperations.forEach { op ->
                        StatusPill(label = op, color = MaterialTheme.colorScheme.primary, showDot = false)
                    }
                }
            }
        }
    }
}
