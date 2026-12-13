package com.example.nfcx.hardware

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.ReaderCompatibilityStatus

/**
 * Result of an active protocol probe / transport initialization attempt on an external reader.
 */
data class ReaderTransportProbeResult(
    val status: ReaderCompatibilityStatus,
    val firmwareSummary: String?,
    val diagnosticMessage: String
)

/**
 * Decoded USB-IF Smart Card CCID Rev 1.1 response header + payload.
 */
data class CcidResponseFrame(
    val messageType: Int,
    val dataLength: Int,
    val slot: Int,
    val sequence: Int,
    val statusByte: Int,
    val errorByte: Int,
    val chainOrClockByte: Int,
    val payload: ByteArray
) {
    /** Bits 0..1 of bStatus: 0 = ICC present & active, 1 = ICC present & inactive, 2 = No ICC present */
    val iccStatus: Int get() = statusByte and 0x03

    /** Bits 6..7 of bStatus: 0 = Processed without error, 1 = Failed, 2 = Time Extension requested */
    val commandStatus: Int get() = (statusByte ushr 6) and 0x03

    val isSuccess: Boolean get() = commandStatus == 0

    val iccStatusLabel: String
        get() = when (iccStatus) {
            0 -> "Card present & active"
            1 -> "Card present (inactive)"
            2 -> "No card on reader pad"
            else -> "RFU ($iccStatus)"
        }
}

/**
 * Implements USB-IF Smart Card CCID Rev 1.1 bulk-endpoint framing and live Android UsbManager probe.
 * Supports PC_to_RDR_GetSlotStatus (0x65), PC_to_RDR_IccPowerOn (0x62), and PC_to_RDR_XfrBlock (0x6F).
 */
object UsbCcidTransport {

    const val CCID_INTERFACE_CLASS = 0x0B

    const val MSG_PC_TO_RDR_ICC_POWER_ON = 0x62
    const val MSG_PC_TO_RDR_GET_SLOT_STATUS = 0x65
    const val MSG_PC_TO_RDR_XFR_BLOCK = 0x6F

    const val MSG_RDR_TO_PC_DATA_BLOCK = 0x80
    const val MSG_RDR_TO_PC_SLOT_STATUS = 0x81

    private const val TRANSFER_TIMEOUT_MS = 1200

    fun buildGetSlotStatusFrame(slot: Int = 0, sequence: Int = 1): ByteArray {
        return buildHeader(
            messageType = MSG_PC_TO_RDR_GET_SLOT_STATUS,
            dataLength = 0,
            slot = slot,
            sequence = sequence,
            param0 = 0x00,
            param1 = 0x00,
            param2 = 0x00
        )
    }

    fun buildIccPowerOnFrame(slot: Int = 0, sequence: Int = 2, powerSelect: Int = 0x00): ByteArray {
        return buildHeader(
            messageType = MSG_PC_TO_RDR_ICC_POWER_ON,
            dataLength = 0,
            slot = slot,
            sequence = sequence,
            param0 = powerSelect and 0xFF, // 0x00 = Automatic voltage selection
            param1 = 0x00,
            param2 = 0x00
        )
    }

    fun buildXfrBlockFrame(
        apdu: ByteArray,
        slot: Int = 0,
        sequence: Int = 3,
        bwi: Int = 0x00
    ): ByteArray {
        val header = buildHeader(
            messageType = MSG_PC_TO_RDR_XFR_BLOCK,
            dataLength = apdu.size,
            slot = slot,
            sequence = sequence,
            param0 = bwi and 0xFF,
            param1 = 0x00,
            param2 = 0x00
        )
        return header + apdu
    }

    fun parseResponseFrame(raw: ByteArray, expectedSequence: Int? = null): Result<CcidResponseFrame> {
        if (raw.size < 10) {
            return Result.failure(IllegalArgumentException("CCID response truncated (${raw.size} bytes; minimum 10-byte header required)."))
        }
        val msgType = raw[0].toInt() and 0xFF
        val dataLen = (raw[1].toInt() and 0xFF) or
            ((raw[2].toInt() and 0xFF) shl 8) or
            ((raw[3].toInt() and 0xFF) shl 16) or
            ((raw[4].toInt() and 0xFF) shl 24)
        val slot = raw[5].toInt() and 0xFF
        val seq = raw[6].toInt() and 0xFF
        val status = raw[7].toInt() and 0xFF
        val error = raw[8].toInt() and 0xFF
        val extra = raw[9].toInt() and 0xFF

        if (expectedSequence != null && seq != (expectedSequence and 0xFF)) {
            return Result.failure(IllegalStateException("CCID sequence mismatch (expected $expectedSequence, received $seq)."))
        }
        if (dataLen < 0 || raw.size < 10 + dataLen) {
            return Result.failure(IllegalArgumentException("CCID payload length ($dataLen B) exceeds received packet size (${raw.size - 10} B)."))
        }
        val payload = if (dataLen > 0) raw.copyOfRange(10, 10 + dataLen) else ByteArray(0)
        return Result.success(
            CcidResponseFrame(
                messageType = msgType,
                dataLength = dataLen,
                slot = slot,
                sequence = seq,
                statusByte = status,
                errorByte = error,
                chainOrClockByte = extra,
                payload = payload
            )
        )
    }

    /**
     * Performs a real USB CCID bulk probe against an attached USB device with granted permission.
     */
    fun initializeAndProbe(usbManager: UsbManager, device: UsbDevice): ReaderTransportProbeResult {
        if (!usbManager.hasPermission(device)) {
            return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.DETECTED,
                firmwareSummary = null,
                diagnosticMessage = "USB device detected; grant Android USB Host permission before protocol initialization."
            )
        }

        val ccidInterface = findCcidInterface(device)
            ?: return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                firmwareSummary = null,
                diagnosticMessage = "USB permission granted, but no Smart Card CCID (Class 0x0B) bulk interface was exposed."
            )

        val (bulkOut, bulkIn) = findBulkEndpoints(ccidInterface)
        if (bulkOut == null || bulkIn == null) {
            return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                firmwareSummary = null,
                diagnosticMessage = "CCID interface #${ccidInterface.id} is missing required Bulk-OUT/Bulk-IN endpoints."
            )
        }

        val connection = usbManager.openDevice(device)
            ?: return ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                firmwareSummary = null,
                diagnosticMessage = "Unable to open UsbDeviceConnection for ${device.productName ?: "USB CCID reader"}."
            )

        return try {
            if (!connection.claimInterface(ccidInterface, true)) {
                return ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                    firmwareSummary = null,
                    diagnosticMessage = "Failed to claim CCID USB interface #${ccidInterface.id}."
                )
            }

            // Step 1: PC_to_RDR_GetSlotStatus
            val slotReq = buildGetSlotStatusFrame(slot = 0, sequence = 1)
            val sent = connection.bulkTransfer(bulkOut, slotReq, slotReq.size, TRANSFER_TIMEOUT_MS)
            if (sent < slotReq.size) {
                return ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                    firmwareSummary = null,
                    diagnosticMessage = "CCID GetSlotStatus bulk-OUT transfer failed ($sent/${slotReq.size} B)."
                )
            }

            val rxBuffer = ByteArray(maxOf(bulkIn.maxPacketSize, 271))
            val readLen = connection.bulkTransfer(bulkIn, rxBuffer, rxBuffer.size, TRANSFER_TIMEOUT_MS)
            if (readLen < 10) {
                return ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                    firmwareSummary = null,
                    diagnosticMessage = "No valid CCID RDR_to_PC_SlotStatus response received (read $readLen B)."
                )
            }

            val parsedSlot = parseResponseFrame(rxBuffer.copyOf(readLen), expectedSequence = 1).getOrElse { err ->
                return ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.PERMISSION_GRANTED,
                    firmwareSummary = null,
                    diagnosticMessage = "CCID response parse error: ${err.message}"
                )
            }

            if (!parsedSlot.isSuccess) {
                return ReaderTransportProbeResult(
                    status = ReaderCompatibilityStatus.PROTOCOL_INITIALIZED,
                    firmwareSummary = "CCID Interface #${ccidInterface.id} • Slot 0 (${parsedSlot.iccStatusLabel})",
                    diagnosticMessage = "CCID framing initialized, reader returned bError=0x${parsedSlot.errorByte.toString(16).uppercase().padStart(2, '0')} (${parsedSlot.iccStatusLabel})."
                )
            }

            // Step 2: If a card is currently on the pad, run PC_to_RDR_IccPowerOn to read ATR
            if (parsedSlot.iccStatus == 0 || parsedSlot.iccStatus == 1) {
                val powerReq = buildIccPowerOnFrame(slot = 0, sequence = 2)
                val pSent = connection.bulkTransfer(bulkOut, powerReq, powerReq.size, TRANSFER_TIMEOUT_MS)
                val pRead = if (pSent == powerReq.size) {
                    connection.bulkTransfer(bulkIn, rxBuffer, rxBuffer.size, TRANSFER_TIMEOUT_MS)
                } else -1
                if (pRead >= 10) {
                    val powerResp = parseResponseFrame(rxBuffer.copyOf(pRead), expectedSequence = 2).getOrNull()
                    if (powerResp != null && powerResp.isSuccess && powerResp.payload.isNotEmpty()) {
                        val atrHex = HexUtils.bytesToHex(powerResp.payload)
                        return ReaderTransportProbeResult(
                            status = ReaderCompatibilityStatus.OPERATIONAL,
                            firmwareSummary = "CCID Rev 1.1 Active • ATR: $atrHex",
                            diagnosticMessage = "USB CCID operational: Slot 0 powered card and returned ATR ($atrHex)."
                        )
                    }
                }
            }

            ReaderTransportProbeResult(
                status = ReaderCompatibilityStatus.OPERATIONAL,
                firmwareSummary = "CCID Rev 1.1 Active • Slot 0: ${parsedSlot.iccStatusLabel}",
                diagnosticMessage = "USB CCID bulk transport operational (${parsedSlot.iccStatusLabel})."
            )
        } finally {
            runCatching { connection.releaseInterface(ccidInterface) }
            runCatching { connection.close() }
        }
    }

    private fun buildHeader(
        messageType: Int,
        dataLength: Int,
        slot: Int,
        sequence: Int,
        param0: Int,
        param1: Int,
        param2: Int
    ): ByteArray {
        return byteArrayOf(
            (messageType and 0xFF).toByte(),
            (dataLength and 0xFF).toByte(),
            ((dataLength ushr 8) and 0xFF).toByte(),
            ((dataLength ushr 16) and 0xFF).toByte(),
            ((dataLength ushr 24) and 0xFF).toByte(),
            (slot and 0xFF).toByte(),
            (sequence and 0xFF).toByte(),
            (param0 and 0xFF).toByte(),
            (param1 and 0xFF).toByte(),
            (param2 and 0xFF).toByte()
        )
    }

    private fun findCcidInterface(device: UsbDevice): UsbInterface? {
        for (i in 0 until device.interfaceCount) {
            val iface = device.getInterface(i)
            if (iface.interfaceClass == CCID_INTERFACE_CLASS) return iface
        }
        return if (device.vendorId == 0x072F && device.interfaceCount > 0) device.getInterface(0) else null
    }

    private fun findBulkEndpoints(iface: UsbInterface): Pair<UsbEndpoint?, UsbEndpoint?> {
        var outEp: UsbEndpoint? = null
        var inEp: UsbEndpoint? = null
        for (i in 0 until iface.endpointCount) {
            val ep = iface.getEndpoint(i)
            if (ep.type == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                if (ep.direction == UsbConstants.USB_DIR_OUT && outEp == null) outEp = ep
                if (ep.direction == UsbConstants.USB_DIR_IN && inEp == null) inEp = ep
            }
        }
        return outEp to inEp
    }
}
