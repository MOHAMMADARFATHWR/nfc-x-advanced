package com.example.nfcx.nfc

import com.example.nfcx.domain.engine.HexUtils

/**
 * Pure-JVM ISO-wrapped MIFARE DESFire multi-frame GET_VERSION reader.
 *
 * Implements the documented 3-frame NXP DESFire GET_VERSION transaction:
 *   Frame 1: Host -> 90 60 00 00 00   | Card -> [7B Hardware Info] 91 AF
 *   Frame 2: Host -> 90 AF 00 00 00   | Card -> [7B Software Info] 91 AF
 *   Frame 3: Host -> 90 AF 00 00 00   | Card -> [14B UID/Batch/Prod] 91 00
 *
 * Enforces a strict maximum frame ceiling (3 frames) to prevent infinite 91 AF loops
 * on non-compliant transponders and aborts cleanly on unexpected status words.
 */
object DesfireVersionAssembler {

    val CMD_GET_VERSION: ByteArray = byteArrayOf(0x90.toByte(), 0x60.toByte(), 0x00, 0x00, 0x00)
    val CMD_ADDITIONAL_FRAME: ByteArray = byteArrayOf(0x90.toByte(), 0xAF.toByte(), 0x00, 0x00, 0x00)

    const val MAX_FRAMES = 3

    data class DesfireVersionResult(
        val complete: Boolean,
        val framesReceived: Int,
        val payloadBytes: ByteArray,
        val payloadHex: String?,
        val lastStatusWordHex: String?,
        val diagnosticNote: String
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is DesfireVersionResult) return false
            return complete == other.complete &&
                framesReceived == other.framesReceived &&
                payloadBytes.contentEquals(other.payloadBytes) &&
                payloadHex == other.payloadHex &&
                lastStatusWordHex == other.lastStatusWordHex &&
                diagnosticNote == other.diagnosticNote
        }

        override fun hashCode(): Int {
            var result = complete.hashCode()
            result = 31 * result + framesReceived
            result = 31 * result + payloadBytes.contentHashCode()
            result = 31 * result + (payloadHex?.hashCode() ?: 0)
            result = 31 * result + (lastStatusWordHex?.hashCode() ?: 0)
            result = 31 * result + diagnosticNote.hashCode()
            return result
        }
    }

    fun readFullVersion(transceive: (ByteArray) -> ByteArray?): DesfireVersionResult {
        val collected = mutableListOf<Byte>()
        var frames = 0
        var lastSw: String? = null
        var nextCmd = CMD_GET_VERSION

        while (frames < MAX_FRAMES) {
            val response = transceive(nextCmd)
            if (response == null || response.size < 2) {
                return DesfireVersionResult(
                    complete = false,
                    framesReceived = frames,
                    payloadBytes = collected.toByteArray(),
                    payloadHex = collected.takeIf { it.isNotEmpty() }?.toByteArray()?.let { HexUtils.bytesToHex(it) },
                    lastStatusWordHex = lastSw,
                    diagnosticNote = "DESFire GET_VERSION aborted on frame ${frames + 1}: empty or short response."
                )
            }

            val sw1 = response[response.size - 2].toInt() and 0xFF
            val sw2 = response[response.size - 1].toInt() and 0xFF
            lastSw = "%02X%02X".format(sw1, sw2)
            val dataLen = response.size - 2

            if (sw1 != 0x91 || (sw2 != 0xAF && sw2 != 0x00)) {
                return DesfireVersionResult(
                    complete = false,
                    framesReceived = frames,
                    payloadBytes = collected.toByteArray(),
                    payloadHex = collected.takeIf { it.isNotEmpty() }?.toByteArray()?.let { HexUtils.bytesToHex(it) },
                    lastStatusWordHex = lastSw,
                    diagnosticNote = "DESFire GET_VERSION stopped at frame ${frames + 1} with unexpected SW=$lastSw."
                )
            }

            for (i in 0 until dataLen) {
                collected += response[i]
            }
            frames++

            if (sw2 == 0x00) {
                val bytes = collected.toByteArray()
                return DesfireVersionResult(
                    complete = true,
                    framesReceived = frames,
                    payloadBytes = bytes,
                    payloadHex = if (bytes.isNotEmpty()) HexUtils.bytesToHex(bytes) else null,
                    lastStatusWordHex = lastSw,
                    diagnosticNote = "DESFire GET_VERSION completed in $frames frame(s) (${bytes.size} bytes)."
                )
            }

            // sw1 == 0x91 && sw2 == 0xAF -> request additional frame
            nextCmd = CMD_ADDITIONAL_FRAME
        }

        // Guard triggered: card still returned 91 AF after MAX_FRAMES
        val bytes = collected.toByteArray()
        return DesfireVersionResult(
            complete = false,
            framesReceived = frames,
            payloadBytes = bytes,
            payloadHex = if (bytes.isNotEmpty()) HexUtils.bytesToHex(bytes) else null,
            lastStatusWordHex = lastSw,
            diagnosticNote = "DESFire GET_VERSION stopped after $MAX_FRAMES frames (loop guard triggered; card still signaled 91 AF)."
        )
    }
}
