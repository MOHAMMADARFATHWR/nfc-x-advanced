package com.example.nfcx.hardware

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import com.example.nfcx.domain.model.ReaderCompatibilityStatus

/**
 * Decoded NXP PN532 normal information response frame (TFI = 0xD5).
 */
data class Pn532ResponseFrame(
    val responseCommandCode: Int,
    val data: ByteArray
)

/**
 * Decoded response payload from PN532 GetFirmwareVersion (0x02 -> 0x03).
 */
data class Pn532FirmwareInfo(
    val icByte: Int,
    val versionMajor: Int,
    val versionMinor: Int,
    val supportFlags: Int
) {
    val supportsIso14443A: Boolean get() = (supportFlags and 0x01) != 0
    val supportsIso14443B: Boolean get() = (supportFlags and 0x02) != 0
    val supportsIso18092: Boolean get() = (supportFlags and 0x04) != 0

    fun toSummaryString(): String {
        val caps = buildList {
            if (supportsIso14443A) add("ISO14443-A")
            if (supportsIso14443B) add("ISO14443-B")
            if (supportsIso18092) add("ISO18092")
        }.joinToString("/")
        val icHex = "0x${icByte.toString(16).uppercase().padStart(2, '0')}"
        return "PN532 IC=$icHex FW v$versionMajor.$versionMinor (${caps.ifEmpty { "Flags 0x${supportFlags.toString(16).uppercase()}" }})"
    }
}

/**
 * Implements NXP PN532 HSU (High-Speed UART, 115200 8N1) protocol framing per NXP UM0701-02:
 *   PREAMBLE (00) | START CODE (00 FF) | LEN | LCS | TFI (D4/D5) | PD0..PDn | DCS | POSTAMBLE (00)
 */
object Pn532HsuTransport {

    const val TFI_HOST_TO_PN532 = 0xD4
    const val TFI_PN532_TO_HOST = 0xD5

    const val CMD_GET_FIRMWARE_VERSION = 0x02
    const val RSP_GET_FIRMWARE_VERSION = 0x03
    const val CMD_SAM_CONFIGURATION = 0x14
    const val RSP_SAM_CONFIGURATION = 0x15
    const val CMD_IN_LIST_PASSIVE_TARGET = 0x4A

    val ACK_FRAME: ByteArray = byteArrayOf(0x00, 0x00, 0xFF.toByte(), 0x00, 0xFF.toByte(), 0x00)

    private const val TRANSFER_TIMEOUT_MS = 1000

    fun buildWakeupPreamble(): ByteArray = byteArrayOf(
        0x55, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    )

    fun buildNormalFrame(commandPayload: ByteArray): ByteArray {
        require(commandPayload.isNotEmpty() && commandPayload.size <= 254) {
            "PN532 normal frame payload must be 1..254 bytes."
        }
        val len = commandPayload.size + 1 // Includes TFI byte (0xD4)
        val lcs = (0 - len) and 0xFF
        var dataSum = TFI_HOST_TO_PN532
        commandPayload.forEach { dataSum += (it.toInt() and 0xFF) }
        val dcs = (0 - dataSum) and 0xFF

        val frame = ByteArray(commandPayload.size + 8)
        frame[0] = 0x00 // Preamble
        frame[1] = 0x00 // Start Code 1
        frame[2] = 0xFF.toByte() // Start Code 2
        frame[3] = len.toByte()
        frame[4] = lcs.toByte()
        frame[5] = TFI_HOST_TO_PN532.toByte()
        commandPayload.copyInto(frame, destinationOffset = 6)
        frame[frame.size - 2] = dcs.toByte()
        frame[frame.size - 1] = 0x00 // Postamble
        return frame
    }

    fun buildGetFirmwareVersionFrame(): ByteArray =
        buildNormalFrame(byteArrayOf(CMD_GET_FIRMWARE_VERSION.toByte()))

    fun buildSamConfigurationFrame(mode: Int = 0x01, timeout: Int = 0x14, irq: Int = 0x01): ByteArray =
        buildNormalFrame(
            byteArrayOf(
                CMD_SAM_CONFIGURATION.toByte(),
                (mode and 0xFF).toByte(),
                (timeout and 0xFF).toByte(),
                (irq and 0xFF).toByte()
            )
        )

    fun buildInListPassiveTargetFrame(maxTargets: Int = 0x01, baudRateType: Int = 0x00): ByteArray =
        buildNormalFrame(
            byteArrayOf(
                CMD_IN_LIST_PASSIVE_TARGET.toByte(),
                (maxTargets and 0xFF).toByte(),
                (baudRateType and 0xFF).toByte()
            )
        )

    fun containsAckFrame(raw: ByteArray): Boolean = findSubsequence(raw, ACK_FRAME) >= 0

    /**
     * Locates and validates a PN532 response frame (`00 00 FF LEN LCS D5 CMD ... DCS 00`),
     * automatically skipping any leading ACK frame (`00 00 FF 00 FF 00`).
     */
    fun parseResponseFrame(raw: ByteArray): Result<Pn532ResponseFrame> {
        var cursor = 0
        while (cursor <= raw.size - 7) {
            if (raw[cursor] == 0x00.toByte() &&
                raw[cursor + 1] == 0x00.toByte() &&
                raw[cursor + 2] == 0xFF.toByte()
            ) {
                val len = raw[cursor + 3].toInt() and 0xFF
                val lcs = raw[cursor + 4].toInt() and 0xFF

                // Skip ACK (00 FF) or NACK (FF 00) frames
                if ((len == 0x00 && lcs == 0xFF) || (len == 0xFF && lcs == 0x00)) {
                    cursor += 6
                    continue
                }

                if (((len + lcs) and 0xFF) != 0) {
                    return Result.failure(IllegalArgumentException("PN532 length checksum (LCS) mismatch: LEN=$len LCS=$lcs."))
                }
                val frameEnd = cursor + 5 + len + 2 // header(5) + TFI+data(len) + DCS(1) + postamble(1)
                if (frameEnd > raw.size) {
                    return Result.failure(IllegalArgumentException("PN532 response frame truncated (need $frameEnd B, got ${raw.size} B)."))
                }
                val tfi = raw[cursor + 5].toInt() and 0xFF
                if (tfi != TFI_PN532_TO_HOST) {
                    return Result.failure(IllegalArgumentException("Unexpected PN532 TFI byte 0x${tfi.toString(16).uppercase()} (expected 0xD5)."))
                }

                var sum = 0
                for (i in 0 until len) {
                    sum += raw[cursor + 5 + i].toInt() and 0xFF
                }
                val dcs = raw[cursor + 5 + len].toInt() and 0xFF
                if (((sum + dcs) and 0xFF) != 0) {
                    return Result.failure(IllegalArgumentException("PN532 data checksum (DCS) mismatch."))
                }

                val cmdCode = raw[cursor + 6].toInt() and 0xFF
                val dataBytes = if (len > 2) raw.copyOfRange(cursor + 7, cursor + 5 + len) else ByteArray(0)
                return Result.success(Pn532ResponseFrame(responseCommandCode = cmdCode, data = dataBytes))
            }
            cursor++
        }
        return Result.failure(IllegalStateException("No valid PN532 response start sequence (00 00 FF) found."))
    }

    fun parseFirmwareVersion(frame: Pn532ResponseFrame): Result<Pn532FirmwareInfo> {
        if (frame.responseCommandCode != RSP_GET_FIRMWARE_VERSION) {
            return Result.failure(IllegalArgumentException("Expected GetFirmwareVersion response 0x03, got 0x${frame.responseCommandCode.toString(16).uppercase()}."))
        }
        if (frame.data.size < 4) {
            return Result.failure(IllegalArgumentException("GetFirmwareVersion payload must be 4 bytes (IC, Ver, Rev, Support)."))
        }
        return Result.success(
            Pn532FirmwareInfo(
                icByte = frame.data[0].toInt() and 0xFF,
                versionMajor = frame.data[1].toInt() and 0xFF,
                versionMinor = frame.data[2].toInt() and 0xFF,
                supportFlags = frame.data[3].toInt() and 0xFF
            )
        )
    }

    /**
     * Attempts a live PN532 HSU handshake (115200 baud init + Wakeup + GetFirmwareVersion + SAMConfiguration)
     * over an attached USB-UART bridge when USB permission is granted.
     */
    fun initializeAndProbe(usbManager: UsbManager, device: UsbDevice): ReaderTransportProbeResult {
        if (!usbManager.hasPermission(device)) {
            return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.DETECTED,
                firmwareSummary = null,
                diagnosticMessage = "USB-UART bridge detected; grant USB Host permission before PN532 HSU initialization."
            )
        }

        val (iface, bulkOut, bulkIn) = findSerialBulkInterface(device)
            ?: return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                firmwareSummary = null,
                diagnosticMessage = "USB permission granted, but no bulk serial endpoints were found on this adapter."
            )

        val connection = usbManager.openDevice(device)
            ?: return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                firmwareSummary = null,
                diagnosticMessage = "Unable to open UsbDeviceConnection for USB-UART bridge."
            )

        return try {
            if (!connection.claimInterface(iface, true)) {
                return ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                    firmwareSummary = null,
                    diagnosticMessage = "Failed to claim USB-UART interface #${iface.id}."
                )
            }

            configureUart115200(connection, device, iface)

            // 1. Send Wake-Up + GetFirmwareVersion (0x02)
            val fwReq = buildWakeupPreamble() + buildGetFirmwareVersionFrame()
            val sent = connection.bulkTransfer(bulkOut, fwReq, fwReq.size, TRANSFER_TIMEOUT_MS)
            if (sent < fwReq.size) {
                return ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                    firmwareSummary = null,
                    diagnosticMessage = "USB-UART write failed ($sent/${fwReq.size} B)."
                )
            }

            val rx = readAvailableBytes(connection, bulkIn, maxBytes = 64)
            val fwFrame = parseResponseFrame(rx).getOrNull()
            val fwInfo = fwFrame?.let { parseFirmwareVersion(it).getOrNull() }
            if (fwInfo == null) {
                return ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                    firmwareSummary = null,
                    diagnosticMessage = "USB-UART bridge permitted, but no PN532 HSU firmware frame was returned. Check 115200 baud, HSU DIP switches, and TX/RX wiring."
                )
            }

            // 2. Send SAMConfiguration (Normal Mode, 1s timeout, IRQ enabled)
            val samReq = buildSamConfigurationFrame()
            connection.bulkTransfer(bulkOut, samReq, samReq.size, TRANSFER_TIMEOUT_MS)
            val samRx = readAvailableBytes(connection, bulkIn, maxBytes = 32)
            val samFrame = parseResponseFrame(samRx).getOrNull()
            val samOk = samFrame != null && samFrame.responseCommandCode == RSP_SAM_CONFIGURATION

            if (samOk) {
                ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.OPERATIONAL,
                    firmwareSummary = fwInfo.toSummaryString(),
                    diagnosticMessage = "PN532 HSU initialized and SAM configured (${fwInfo.toSummaryString()})."
                )
            } else {
                ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.PROTOCOL_INITIALIZED,
                    firmwareSummary = fwInfo.toSummaryString(),
                    diagnosticMessage = "PN532 firmware detected (${fwInfo.toSummaryString()}), but SAMConfiguration did not acknowledge."
                )
            }
        } finally {
            runCatching { connection.releaseInterface(iface) }
            runCatching { connection.close() }
        }
    }

    private fun configureUart115200(connection: UsbDeviceConnection, device: UsbDevice, iface: UsbInterface) {
        when (device.vendorId) {
            // Silicon Labs CP210x: IFC_ENABLE (0x00) + SET_BAUDRATE (0x1E, 115200 LE)
            0x10C4 -> {
                connection.controlTransfer(0x41, 0x00, 0x0001, iface.id, null, 0, 500)
                val baudLe = byteArrayOf(0x00, 0xC2.toByte(), 0x01, 0x00) // 115200
                connection.controlTransfer(0x41, 0x1E, 0x0000, iface.id, baudLe, baudLe.size, 500)
            }
            // FTDI FT232R/FT232H: RESET + SET_BAUD_RATE (divisor 26 -> ~115384 bps)
            0x0403 -> {
                connection.controlTransfer(0x40, 0x00, 0x0000, iface.id, null, 0, 500)
                connection.controlTransfer(0x40, 0x03, 0x001A, iface.id, null, 0, 500)
                connection.controlTransfer(0x40, 0x04, 0x0008, iface.id, null, 0, 500) // 8N1
            }
            // Standard USB CDC-ACM SET_LINE_CODING (115200, 1 stop bit, no parity, 8 data bits)
            else -> {
                val lineCoding = byteArrayOf(0x00, 0xC2.toByte(), 0x01, 0x00, 0x00, 0x00, 0x08)
                connection.controlTransfer(0x21, 0x20, 0x0000, iface.id, lineCoding, lineCoding.size, 500)
            }
        }
    }

    private fun readAvailableBytes(connection: UsbDeviceConnection, bulkIn: UsbEndpoint, maxBytes: Int): ByteArray {
        val acc = ArrayList<Byte>(maxBytes)
        val chunk = ByteArray(maxOf(bulkIn.maxPacketSize, 64))
        repeat(3) {
            val n = connection.bulkTransfer(bulkIn, chunk, chunk.size, 350)
            if (n > 0) {
                for (i in 0 until n) {
                    if (acc.size < maxBytes) acc.add(chunk[i])
                }
            }
        }
        return acc.toByteArray()
    }

    private fun findSerialBulkInterface(device: UsbDevice): Triple<UsbInterface, UsbEndpoint, UsbEndpoint>? {
        for (i in 0 until device.interfaceCount) {
            val iface = device.getInterface(i)
            var outEp: UsbEndpoint? = null
            var inEp: UsbEndpoint? = null
            for (j in 0 until iface.endpointCount) {
                val ep = iface.getEndpoint(j)
                if (ep.type == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                    if (ep.direction == UsbConstants.USB_DIR_OUT && outEp == null) outEp = ep
                    if (ep.direction == UsbConstants.USB_DIR_IN && inEp == null) inEp = ep
                }
            }
            if (outEp != null && inEp != null) {
                return Triple(iface, outEp, inEp)
            }
        }
        return null
    }

    private fun findSubsequence(haystack: ByteArray, needle: ByteArray): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }
}
