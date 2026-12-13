package com.example.nfcx.hardware

import android.Manifest
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.example.nfcx.domain.model.ExternalReaderInfo
import com.example.nfcx.domain.model.ReaderCompatibilityStatus
import com.example.nfcx.domain.model.ReaderConnectionType
import java.util.concurrent.ConcurrentHashMap

/**
 * Pluggable Hardware Abstraction Layer (HAL) for external NFC/RFID readers.
 * Uses real Android USB Host APIs (UsbManager) and Bluetooth APIs (BluetoothManager)
 * with explicit four-stage lifecycle transparency:
 *   DETECTED -> PERMISSION_GRANTED -> PROTOCOL_INITIALIZED -> OPERATIONAL
 */
interface ExternalNfcReaderDriver {
    val driverId: String
    val supportedFamily: String
    fun matchesUsbDevice(device: UsbDevice): Boolean
    fun describeUsbDevice(
        device: UsbDevice,
        hasUsbPermission: Boolean,
        probeResult: ReaderTransportProbeResult? = null
    ): ExternalReaderInfo
    fun probeUsbDevice(usbManager: UsbManager, device: UsbDevice): ReaderTransportProbeResult
}

class AcsCcidUsbDriver : ExternalNfcReaderDriver {
    override val driverId: String = "driver_acs_ccid"
    override val supportedFamily: String = "ACS ACR122U / ACR1252U / USB CCID"

    override fun matchesUsbDevice(device: UsbDevice): Boolean {
        val isAcs = device.vendorId == 0x072F
        val hasCcidInterface = (0 until device.interfaceCount).any {
            device.getInterface(it).interfaceClass == UsbCcidTransport.CCID_INTERFACE_CLASS
        }
        return isAcs || hasCcidInterface
    }

    override fun describeUsbDevice(
        device: UsbDevice,
        hasUsbPermission: Boolean,
        probeResult: ReaderTransportProbeResult?
    ): ExternalReaderInfo {
        val model = when {
            device.vendorId == 0x072F && device.productId == 0x2200 -> "ACS ACR122U (USB CCID)"
            device.vendorId == 0x072F && device.productId == 0x223B -> "ACS ACR1252U (USB CCID)"
            else -> device.productName ?: "Generic USB CCID Smart Card Reader"
        }
        val status = when {
            !hasUsbPermission -> ReaderCompatibilityStatus.DETECTED
            probeResult != null -> probeResult.status
            else -> ReaderCompatibilityStatus.PERMISSION_GRANTED
        }
        val notes = when {
            !hasUsbPermission -> "USB CCID reader detected. Tap 'USB OTG Auth' to grant Android USB Host permission."
            probeResult != null -> probeResult.diagnosticMessage
            else -> "USB permission granted. Tap 'Initialize Protocol' to run CCID PC_to_RDR_GetSlotStatus and card power-on."
        }
        return ExternalReaderInfo(
            id = "usb_${device.deviceId}",
            name = model,
            modelFamily = "USB CCID / PC/SC",
            connectionType = ReaderConnectionType.USB_OTG_CCID,
            compatibilityStatus = status,
            vendorIdHex = "0x${device.vendorId.toString(16).uppercase().padStart(4, '0')}",
            productIdHex = "0x${device.productId.toString(16).uppercase().padStart(4, '0')}",
            firmwareInfo = probeResult?.firmwareSummary
                ?: "USB Interfaces: ${device.interfaceCount} • USB Spec: ${device.version}",
            supportedOperations = listOf(
                "CCID GetSlotStatus (0x65) / IccPowerOn (0x62)",
                "CCID XfrBlock (0x6F) ISO 7816-4 APDU",
                "DESFire / ISO-DEP Diagnostics",
                "MIFARE Classic Hardware Support (ACR122U/1252U)"
            ),
            compatibilityNotes = notes,
            isCurrentlyAttached = true
        )
    }

    override fun probeUsbDevice(usbManager: UsbManager, device: UsbDevice): ReaderTransportProbeResult =
        UsbCcidTransport.initializeAndProbe(usbManager, device)
}

class Pn532SerialBridgeDriver : ExternalNfcReaderDriver {
    override val driverId: String = "driver_pn532_uart"
    override val supportedFamily: String = "NXP PN532 (USB-UART OTG)"

    private val uartBridgeVendors = setOf(0x10C4, 0x0403, 0x1A86, 0x067B)

    override fun matchesUsbDevice(device: UsbDevice): Boolean = device.vendorId in uartBridgeVendors

    override fun describeUsbDevice(
        device: UsbDevice,
        hasUsbPermission: Boolean,
        probeResult: ReaderTransportProbeResult?
    ): ExternalReaderInfo {
        val status = when {
            !hasUsbPermission -> ReaderCompatibilityStatus.DETECTED
            probeResult != null -> probeResult.status
            else -> ReaderCompatibilityStatus.PERMISSION_GRANTED
        }
        val notes = when {
            !hasUsbPermission -> "USB-UART adapter detected. Grant USB Host permission, then initialize PN532 HSU framing (115200 baud)."
            probeResult != null -> probeResult.diagnosticMessage
            else -> "USB permission granted. Verify PN532 DIP switches are set to HSU mode and tap 'Initialize Protocol'."
        }
        return ExternalReaderInfo(
            id = "usb_${device.deviceId}",
            name = device.productName ?: "USB-UART Bridge (PN532 HSU Candidate)",
            modelFamily = "PN532 UART / HSU",
            connectionType = ReaderConnectionType.USB_OTG_SERIAL,
            compatibilityStatus = status,
            vendorIdHex = "0x${device.vendorId.toString(16).uppercase().padStart(4, '0')}",
            productIdHex = "0x${device.productId.toString(16).uppercase().padStart(4, '0')}",
            firmwareInfo = probeResult?.firmwareSummary
                ?: "USB-Serial Bridge (PN532 115200 baud HSU framing ready)",
            supportedOperations = listOf(
                "PN532 GetFirmwareVersion (0x02)",
                "PN532 SAMConfiguration (0x14)",
                "InListPassiveTarget (0x4A, 106 kbps Type A)"
            ),
            compatibilityNotes = notes,
            isCurrentlyAttached = true
        )
    }

    override fun probeUsbDevice(usbManager: UsbManager, device: UsbDevice): ReaderTransportProbeResult =
        Pn532HsuTransport.initializeAndProbe(usbManager, device)
}

class Proxmark3UsbDriver : ExternalNfcReaderDriver {
    override val driverId: String = "driver_pm3_cdc"
    override val supportedFamily: String = "Proxmark3 (USB CDC)"

    override fun matchesUsbDevice(device: UsbDevice): Boolean {
        return (device.vendorId == 0x9AC4 && device.productId == 0x4B8F) ||
            (device.vendorId == 0x2D2D && device.productId == 0x504D)
    }

    override fun describeUsbDevice(
        device: UsbDevice,
        hasUsbPermission: Boolean,
        probeResult: ReaderTransportProbeResult?
    ): ExternalReaderInfo {
        val status = when {
            !hasUsbPermission -> ReaderCompatibilityStatus.DETECTED
            probeResult != null -> probeResult.status
            else -> ReaderCompatibilityStatus.PERMISSION_GRANTED
        }
        return ExternalReaderInfo(
            id = "usb_${device.deviceId}",
            name = device.productName ?: "Proxmark3 RFID Research Device",
            modelFamily = "Proxmark3 CDC-ACM",
            connectionType = ReaderConnectionType.USB_OTG_SERIAL,
            compatibilityStatus = status,
            vendorIdHex = "0x${device.vendorId.toString(16).uppercase().padStart(4, '0')}",
            productIdHex = "0x${device.productId.toString(16).uppercase().padStart(4, '0')}",
            firmwareInfo = probeResult?.firmwareSummary
                ?: "USB CDC-ACM Interface • Authorized Diagnostics Only",
            supportedOperations = listOf(
                "Authorized LF (125 kHz) / HF (13.56 MHz) Antenna Diagnostics",
                "ISO 14443-A/B & ISO 15693 Frame Inspection",
                "Safe Read-Only RF Telemetry"
            ),
            compatibilityNotes = probeResult?.diagnosticMessage
                ?: "Proxmark3 detected via USB OTG. Full CDC-NG command framing requires compatible research client firmware; offensive/cloning routines are excluded by policy.",
            isCurrentlyAttached = true
        )
    }

    override fun probeUsbDevice(usbManager: UsbManager, device: UsbDevice): ReaderTransportProbeResult {
        if (!usbManager.hasPermission(device)) {
            return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.DETECTED,
                firmwareSummary = null,
                diagnosticMessage = "Proxmark3 detected; grant Android USB Host permission first."
            )
        }
        val conn = usbManager.openDevice(device)
            ?: return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                firmwareSummary = null,
                diagnosticMessage = "USB permission granted, but UsbDeviceConnection could not be opened."
            )
        return try {
            val iface = (0 until device.interfaceCount).map { device.getInterface(it) }
                .firstOrNull { it.interfaceClass == 0x0A || it.interfaceClass == 0x02 }
            if (iface != null && conn.claimInterface(iface, true)) {
                conn.releaseInterface(iface)
                ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.PROTOCOL_INITIALIZED,
                    firmwareSummary = "USB CDC-ACM Interface #${iface.id} Claimed",
                    diagnosticMessage = "CDC-ACM interface claimed. Full Proxmark3 NG packet command framing is scheduled for P5; authorized telemetry only."
                )
            } else {
                ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                    firmwareSummary = null,
                    diagnosticMessage = "USB permission granted, but CDC-ACM data interface was not claimable."
                )
            }
        } finally {
            runCatching { conn.close() }
        }
    }
}

class ExternalHardwareManager(
    private val context: Context,
    private val drivers: List<ExternalNfcReaderDriver> = listOf(
        AcsCcidUsbDriver(),
        Proxmark3UsbDriver(),
        Pn532SerialBridgeDriver()
    )
) {
    private val liveProbeCache = ConcurrentHashMap<String, ReaderTransportProbeResult>()

    fun hasUsbHostFeature(): Boolean =
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST)

    fun hasBluetoothPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    /**
     * Executes a real transport-level initialization probe (CCID bulk or PN532 HSU UART)
     * for a specific attached external reader ID.
     */
    fun probeAttachedReader(readerId: String): ReaderTransportProbeResult {
        if (readerId.startsWith("bt_")) {
            val btResult = ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                firmwareSummary = "Bonded Bluetooth Device (Vendor GATT/SPP Profile Required)",
                diagnosticMessage = "Bluetooth device is paired and permitted, but vendor-specific BLE GATT/SPP APDU framing (e.g. ACR1255U-J1) is not yet initialized."
            )
            liveProbeCache[readerId] = btResult
            return btResult
        }

        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
            ?: return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST,
                firmwareSummary = null,
                diagnosticMessage = "Android USB Host service is unavailable on this device."
            )

        val targetId = readerId.removePrefix("usb_").toIntOrNull()
        val device = usbManager.deviceList.values.firstOrNull { it.deviceId == targetId }
            ?: return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.NOT_CONNECTED,
                firmwareSummary = null,
                diagnosticMessage = "Target USB reader is no longer attached."
            )

        val driver = drivers.firstOrNull { it.matchesUsbDevice(device) }
            ?: return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.DETECTED,
                firmwareSummary = null,
                diagnosticMessage = "No matching NFC reader transport driver found for USB VID 0x${device.vendorId.toString(16)}."
            )

        val result = driver.probeUsbDevice(usbManager, device)
        liveProbeCache[readerId] = result
        return result
    }

    fun inspectHardwareCatalog(): List<ExternalReaderInfo> {
        val detected = mutableListOf<ExternalReaderInfo>()
        val usbHostSupported = hasUsbHostFeature()
        val activeUsbKeys = mutableSetOf<String>()

        // 1. Live Android USB Host enumeration
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
        if (usbHostSupported && usbManager != null) {
            usbManager.deviceList.values.forEach { device ->
                val driver = drivers.firstOrNull { it.matchesUsbDevice(device) }
                if (driver != null) {
                    val key = "usb_${device.deviceId}"
                    activeUsbKeys += key
                    val hasPerm = usbManager.hasPermission(device)
                    val cached = if (hasPerm) liveProbeCache[key] else null
                    detected += driver.describeUsbDevice(device, hasPerm, cached)
                }
            }
        }
        // Evict stale USB cache entries for detached devices
        liveProbeCache.keys.filter { it.startsWith("usb_") && it !in activeUsbKeys }.forEach {
            liveProbeCache.remove(it)
        }

        // 2. Live Paired Bluetooth NFC reader enumeration (honestly reported as PERMISSION_GRANTED until GATT init)
        val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val btAdapter = btManager?.adapter
        if (btAdapter != null && btAdapter.isEnabled && hasBluetoothPermission()) {
            runCatching {
                btAdapter.bondedDevices.orEmpty()
                    .filter { dev ->
                        val n = dev.name.orEmpty().lowercase()
                        n.contains("acr") || n.contains("nfc") || n.contains("rfid") ||
                            n.contains("pn532") || n.contains("flomio") || n.contains("chameleon")
                    }
                    .forEach { dev ->
                        val key = "bt_${dev.address}"
                        val cached = liveProbeCache[key]
                        detected += ExternalReaderInfo(
                            id = key,
                            name = dev.name ?: "Bluetooth NFC Reader",
                            modelFamily = "Bluetooth / BLE NFC",
                            connectionType = ReaderConnectionType.BLUETOOTH_BLE,
                            compatibilityStatus = cached?.status ?: ReaderCompatibilityStatus.PERMISSION_GRANTED,
                            firmwareInfo = cached?.firmwareSummary ?: "Paired Bluetooth Device (Bonded; GATT Not Initialized)",
                            supportedOperations = listOf("Wireless NDEF & ISO-DEP Diagnostics", "Vendor BLE GATT APDU Tunnel"),
                            compatibilityNotes = cached?.diagnosticMessage
                                ?: "Paired Bluetooth reader detected with permission granted. Not yet Operational: vendor-specific BLE GATT/SPP framing is required for live tag transceive.",
                            isCurrentlyAttached = true
                        )
                    }
            }
        }

        // 3. Reference compatibility matrix for supported external reader families (clearly marked Not Connected unless attached)
        val referenceMatrix = listOf(
            ExternalReaderInfo(
                id = "ref_acr122u",
                name = "ACS ACR122U",
                modelFamily = "USB CCID (PN532-based)",
                connectionType = ReaderConnectionType.USB_OTG_CCID,
                compatibilityStatus = if (usbHostSupported) ReaderCompatibilityStatus.NOT_CONNECTED else ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST,
                vendorIdHex = "0x072F",
                productIdHex = "0x2200",
                firmwareInfo = "CCID Rev 1.1 transport implemented • Requires USB OTG 5V power",
                supportedOperations = listOf("CCID GetSlotStatus", "IccPowerOn (ATR)", "XfrBlock APDU", "MIFARE Classic / NTAG21x"),
                compatibilityNotes = "Supported via built-in UsbCcidTransport. Some phones require a powered USB hub to sustain RF antenna current."
            ),
            ExternalReaderInfo(
                id = "ref_acr1252u",
                name = "ACS ACR1252U",
                modelFamily = "USB CCID NFC Forum Certified",
                connectionType = ReaderConnectionType.USB_OTG_CCID,
                compatibilityStatus = if (usbHostSupported) ReaderCompatibilityStatus.NOT_CONNECTED else ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST,
                vendorIdHex = "0x072F",
                productIdHex = "0x223B",
                firmwareInfo = "CCID Rev 1.1 transport implemented • SAM Slot",
                supportedOperations = listOf("CCID GetSlotStatus", "IccPowerOn (ATR)", "XfrBlock APDU", "DESFire / ISO-DEP"),
                compatibilityNotes = "Recommended USB-C / OTG CCID reader with stable Android power profile."
            ),
            ExternalReaderInfo(
                id = "ref_pn532",
                name = "NXP PN532 Module (HSU UART)",
                modelFamily = "PN532 Serial / OTG",
                connectionType = ReaderConnectionType.USB_OTG_SERIAL,
                compatibilityStatus = if (usbHostSupported) ReaderCompatibilityStatus.NOT_CONNECTED else ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST,
                vendorIdHex = "CP210x / FT232R",
                productIdHex = "UART Bridge",
                firmwareInfo = "PN532 HSU 115200 baud framing implemented (GetFirmwareVersion + SAMConfig)",
                supportedOperations = listOf("GetFirmwareVersion (0x02)", "SAMConfiguration (0x14)", "InListPassiveTarget (0x4A)"),
                compatibilityNotes = "Requires USB-to-TTL serial adapter (CP210x/FT232R) and PN532 DIP switches set to HSU mode."
            ),
            ExternalReaderInfo(
                id = "ref_proxmark3",
                name = "Proxmark3 (RDV4 / Easy)",
                modelFamily = "USB CDC-ACM Research",
                connectionType = ReaderConnectionType.USB_OTG_SERIAL,
                compatibilityStatus = if (usbHostSupported) ReaderCompatibilityStatus.NOT_CONNECTED else ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST,
                vendorIdHex = "0x9AC4",
                productIdHex = "0x4B8F",
                firmwareInfo = "USB CDC-ACM interface detection • Full NG framing planned (P5)",
                supportedOperations = listOf("Authorized 125 kHz LF & 13.56 MHz HF Diagnostics", "ISO 14443 / 15693 Telemetry"),
                compatibilityNotes = "Required for 125 kHz LF RFID inspection (Android phone antennas are 13.56 MHz HF only). Offensive/cloning routines excluded."
            ),
            ExternalReaderInfo(
                id = "ref_ccid_generic",
                name = "Generic USB CCID Smart Card Reader",
                modelFamily = "USB Class 0x0B",
                connectionType = ReaderConnectionType.USB_OTG_CCID,
                compatibilityStatus = if (usbHostSupported) ReaderCompatibilityStatus.NOT_CONNECTED else ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST,
                vendorIdHex = "Class 0x0B",
                productIdHex = "Standard CCID",
                firmwareInfo = "USB-IF Smart Card CCID Rev 1.1 bulk framing implemented",
                supportedOperations = listOf("ISO 7816-4 T=0 / T=1", "Contactless ISO-DEP (if dual-interface)"),
                compatibilityNotes = "Contactless capability depends on whether the attached CCID reader includes an RF antenna."
            ),
            ExternalReaderInfo(
                id = "ref_ble_nfc",
                name = "Bluetooth / BLE NFC Readers (e.g., ACR1255U-J1)",
                modelFamily = "Bluetooth GATT / SPP",
                connectionType = ReaderConnectionType.BLUETOOTH_BLE,
                compatibilityStatus = when {
                    btAdapter == null -> ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST
                    !hasBluetoothPermission() -> ReaderCompatibilityStatus.DETECTED
                    else -> ReaderCompatibilityStatus.NOT_CONNECTED
                },
                firmwareInfo = "Bluetooth pairing discovery active • Vendor GATT profile planned",
                supportedOperations = listOf("Paired Reader Discovery", "Wireless ISO 14443-A/B (Vendor Profile Pending)"),
                compatibilityNotes = "Grant Bluetooth permission to discover bonded BLE/BT readers; vendor GATT APDU framing varies by manufacturer."
            )
        )

        return detected + referenceMatrix
    }

    fun getAttachedUsbDevices(): List<UsbDevice> {
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return emptyList()
        return usbManager.deviceList.values.filter { dev -> drivers.any { it.matchesUsbDevice(dev) } }
    }
}
