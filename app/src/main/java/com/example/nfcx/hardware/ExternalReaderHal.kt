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

/**
 * Pluggable Hardware Abstraction Layer (HAL) for external NFC/RFID readers.
 * Uses real Android USB Host APIs (UsbManager) and Bluetooth APIs (BluetoothManager)
 * without fabricating compatibility or unsupported device connections.
 */
interface ExternalNfcReaderDriver {
    val driverId: String
    val supportedFamily: String
    fun matchesUsbDevice(device: UsbDevice): Boolean
    fun describeUsbDevice(device: UsbDevice, hasUsbPermission: Boolean): ExternalReaderInfo
}

class AcsCcidUsbDriver : ExternalNfcReaderDriver {
    override val driverId: String = "driver_acs_ccid"
    override val supportedFamily: String = "ACS ACR122U / ACR1252U / USB CCID"

    override fun matchesUsbDevice(device: UsbDevice): Boolean {
        val isAcs = device.vendorId == 0x072F
        val hasCcidInterface = (0 until device.interfaceCount).any {
            device.getInterface(it).interfaceClass == 0x0B // USB Smart Card CCID class
        }
        return isAcs || hasCcidInterface
    }

    override fun describeUsbDevice(device: UsbDevice, hasUsbPermission: Boolean): ExternalReaderInfo {
        val model = when {
            device.vendorId == 0x072F && device.productId == 0x2200 -> "ACS ACR122U (USB CCID)"
            device.vendorId == 0x072F && device.productId == 0x223B -> "ACS ACR1252U (USB CCID)"
            else -> device.productName ?: "Generic USB CCID Smart Card Reader"
        }
        return ExternalReaderInfo(
            id = "usb_${device.deviceId}",
            name = model,
            modelFamily = "USB CCID / PC/SC",
            connectionType = ReaderConnectionType.USB_OTG_CCID,
            compatibilityStatus = if (hasUsbPermission) ReaderCompatibilityStatus.CONNECTED_READY else ReaderCompatibilityStatus.PERMISSION_REQUIRED,
            vendorIdHex = "0x${device.vendorId.toString(16).uppercase().padStart(4, '0')}",
            productIdHex = "0x${device.productId.toString(16).uppercase().padStart(4, '0')}",
            firmwareInfo = "USB Interface Count: ${device.interfaceCount} • Version: ${device.version}",
            supportedOperations = listOf(
                "ISO 14443-A/B APDU Framing",
                "PC/SC Escape & GET_UID (FF CA 00 00 00)",
                "DESFire / ISO-DEP Diagnostics",
                "MIFARE Classic Hardware Support (ACR122U/1252U)"
            ),
            compatibilityNotes = if (hasUsbPermission) {
                "USB Host CCID bulk endpoints detected and permitted."
            } else {
                "Tap 'Request USB Permission' to grant Android USB Host OTG access."
            },
            isCurrentlyAttached = true
        )
    }
}

class Pn532SerialBridgeDriver : ExternalNfcReaderDriver {
    override val driverId: String = "driver_pn532_uart"
    override val supportedFamily: String = "NXP PN532 (USB-UART OTG)"

    private val uartBridgeVendors = setOf(0x10C4, 0x0403, 0x1A86, 0x067B)

    override fun matchesUsbDevice(device: UsbDevice): Boolean = device.vendorId in uartBridgeVendors

    override fun describeUsbDevice(device: UsbDevice, hasUsbPermission: Boolean): ExternalReaderInfo {
        return ExternalReaderInfo(
            id = "usb_${device.deviceId}",
            name = device.productName ?: "USB-UART Bridge (PN532 HSU Candidate)",
            modelFamily = "PN532 UART / HSU",
            connectionType = ReaderConnectionType.USB_OTG_SERIAL,
            compatibilityStatus = if (hasUsbPermission) ReaderCompatibilityStatus.DRIVER_BRIDGE_REQUIRED else ReaderCompatibilityStatus.PERMISSION_REQUIRED,
            vendorIdHex = "0x${device.vendorId.toString(16).uppercase().padStart(4, '0')}",
            productIdHex = "0x${device.productId.toString(16).uppercase().padStart(4, '0')}",
            firmwareInfo = "USB-Serial Bridge (115200 baud HSU framing expected)",
            supportedOperations = listOf(
                "PN532 GetFirmwareVersion (0x02)",
                "InListPassiveTarget (106 kbps Type A/B)",
                "Raw ISO 14443-3A & MIFARE Diagnostics"
            ),
            compatibilityNotes = "USB-Serial adapter detected; verify PN532 DIP switches are set to HSU (High Speed UART) mode.",
            isCurrentlyAttached = true
        )
    }
}

class Proxmark3UsbDriver : ExternalNfcReaderDriver {
    override val driverId: String = "driver_pm3_cdc"
    override val supportedFamily: String = "Proxmark3 (USB CDC)"

    override fun matchesUsbDevice(device: UsbDevice): Boolean {
        return (device.vendorId == 0x9AC4 && device.productId == 0x4B8F) ||
            (device.vendorId == 0x2D2D && device.productId == 0x504D)
    }

    override fun describeUsbDevice(device: UsbDevice, hasUsbPermission: Boolean): ExternalReaderInfo {
        return ExternalReaderInfo(
            id = "usb_${device.deviceId}",
            name = device.productName ?: "Proxmark3 RFID Research Device",
            modelFamily = "Proxmark3 CDC-ACM",
            connectionType = ReaderConnectionType.USB_OTG_SERIAL,
            compatibilityStatus = if (hasUsbPermission) ReaderCompatibilityStatus.DRIVER_BRIDGE_REQUIRED else ReaderCompatibilityStatus.PERMISSION_REQUIRED,
            vendorIdHex = "0x${device.vendorId.toString(16).uppercase().padStart(4, '0')}",
            productIdHex = "0x${device.productId.toString(16).uppercase().padStart(4, '0')}",
            firmwareInfo = "USB CDC-ACM Interface • Requires authorized research firmware",
            supportedOperations = listOf(
                "Authorized LF/HF Antenna Tuning & Diagnostics",
                "ISO 14443-A/B & ISO 15693 Frame Inspection",
                "Safe Read-Only RF Telemetry"
            ),
            compatibilityNotes = "Proxmark3 detected via USB OTG. NFC-X restricts operations to authorized diagnostics and telemetry.",
            isCurrentlyAttached = true
        )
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

    fun hasUsbHostFeature(): Boolean =
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST)

    fun hasBluetoothPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    fun inspectHardwareCatalog(): List<ExternalReaderInfo> {
        val detected = mutableListOf<ExternalReaderInfo>()
        val usbHostSupported = hasUsbHostFeature()

        // 1. Live Android USB Host enumeration
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
        if (usbHostSupported && usbManager != null) {
            usbManager.deviceList.values.forEach { device ->
                val driver = drivers.firstOrNull { it.matchesUsbDevice(device) }
                if (driver != null) {
                    detected += driver.describeUsbDevice(device, usbManager.hasPermission(device))
                }
            }
        }

        // 2. Live Paired Bluetooth NFC reader enumeration (with explicit runtime permission check)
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
                        detected += ExternalReaderInfo(
                            id = "bt_${dev.address}",
                            name = dev.name ?: "Bluetooth NFC Reader",
                            modelFamily = "Bluetooth / BLE NFC",
                            connectionType = ReaderConnectionType.BLUETOOTH_BLE,
                            compatibilityStatus = ReaderCompatibilityStatus.CONNECTED_READY,
                            firmwareInfo = "Paired Bluetooth Device (Bond State: Bonded)",
                            supportedOperations = listOf("Wireless NDEF & ISO-DEP Diagnostics", "BLE GATT APDU Tunnel"),
                            compatibilityNotes = "Paired Bluetooth NFC reader discovered. Vendor GATT profile required for APDU framing.",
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
                firmwareInfo = "Requires USB OTG cable & 5V host bus power",
                supportedOperations = listOf("ISO 14443-A/B", "MIFARE Classic", "FeliCa", "NTAG21x", "PC/SC APDU"),
                compatibilityNotes = "Works on Android devices with USB Host OTG power output; some phones require a powered USB hub."
            ),
            ExternalReaderInfo(
                id = "ref_acr1252u",
                name = "ACS ACR1252U",
                modelFamily = "USB CCID NFC Forum Certified",
                connectionType = ReaderConnectionType.USB_OTG_CCID,
                compatibilityStatus = if (usbHostSupported) ReaderCompatibilityStatus.NOT_CONNECTED else ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST,
                vendorIdHex = "0x072F",
                productIdHex = "0x223B",
                firmwareInfo = "CCID + SAM Slot • Firmware upgradeable",
                supportedOperations = listOf("ISO 14443-A/B", "MIFARE DESFire", "FeliCa", "ISO-DEP Extended APDU"),
                compatibilityNotes = "Recommended USB-C / OTG CCID reader with stable Android power draw."
            ),
            ExternalReaderInfo(
                id = "ref_pn532",
                name = "NXP PN532 Module (HSU UART)",
                modelFamily = "PN532 Serial / OTG",
                connectionType = ReaderConnectionType.USB_OTG_SERIAL,
                compatibilityStatus = if (usbHostSupported) ReaderCompatibilityStatus.NOT_CONNECTED else ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST,
                vendorIdHex = "CP210x / FT232R",
                productIdHex = "UART Bridge",
                firmwareInfo = "PN532 v1.6 over 115200 baud HSU",
                supportedOperations = listOf("ISO 14443-A", "MIFARE Classic", "NTAG21x", "Raw RF Framing"),
                compatibilityNotes = "Requires USB-to-TTL serial adapter (FTDI/CP2102/CH340) and HSU jumper configuration."
            ),
            ExternalReaderInfo(
                id = "ref_proxmark3",
                name = "Proxmark3 (RDV4 / Easy)",
                modelFamily = "USB CDC-ACM Research",
                connectionType = ReaderConnectionType.USB_OTG_SERIAL,
                compatibilityStatus = if (usbHostSupported) ReaderCompatibilityStatus.NOT_CONNECTED else ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST,
                vendorIdHex = "0x9AC4",
                productIdHex = "0x4B8F",
                firmwareInfo = "USB CDC Serial • Authorized Diagnostics Only",
                supportedOperations = listOf("HF/LF Antenna Diagnostics", "ISO 14443 / 15693 Telemetry", "Authorized Protocol Trace"),
                compatibilityNotes = "Requires compatible OTG power and CDC serial framing; offensive/cloning routines are excluded by policy."
            ),
            ExternalReaderInfo(
                id = "ref_ccid_generic",
                name = "Generic USB CCID Smart Card Reader",
                modelFamily = "USB Class 0x0B",
                connectionType = ReaderConnectionType.USB_OTG_CCID,
                compatibilityStatus = if (usbHostSupported) ReaderCompatibilityStatus.NOT_CONNECTED else ReaderCompatibilityStatus.UNSUPPORTED_ON_HOST,
                vendorIdHex = "Class 0x0B",
                productIdHex = "Standard CCID",
                firmwareInfo = "USB-IF Smart Card CCID Specification",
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
                    !hasBluetoothPermission() -> ReaderCompatibilityStatus.PERMISSION_REQUIRED
                    else -> ReaderCompatibilityStatus.NOT_CONNECTED
                },
                firmwareInfo = "BLE 4.0+ / Classic SPP",
                supportedOperations = listOf("Wireless ISO 14443-A/B", "NDEF & ISO-DEP Diagnostics"),
                compatibilityNotes = "Grant Bluetooth permission to scan paired BLE/BT NFC readers; vendor SDK protocol support varies by model."
            )
        )

        return detected + referenceMatrix
    }

    fun getAttachedUsbDevices(): List<UsbDevice> {
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return emptyList()
        return usbManager.deviceList.values.filter { dev -> drivers.any { it.matchesUsbDevice(dev) } }
    }
}
