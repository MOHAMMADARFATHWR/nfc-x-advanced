package com.example.nfcx.nfc

import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.os.SystemClock
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.ApduCommandSpec
import com.example.nfcx.domain.model.ApduExchangeResult
import com.example.nfcx.domain.model.ApduStatusWord

/**
 * Safe ISO/IEC 7816-4 APDU inspection, framing, status-word classification,
 * and authorized read-only transceive engine.
 */
class ApduEngine {

    val safeReadOnlyPresets: List<ApduCommandSpec> = listOf(
        ApduCommandSpec(
            id = "select_ndef_app",
            name = "Select NFC Forum NDEF Application",
            description = "Selects Type 4 Tag NDEF Application AID (D2760000850101) per NFC Forum T4T spec.",
            hexCommand = "00 A4 04 00 07 D2 76 00 00 85 01 01 00",
            standardReference = "NFC Forum Type 4 Tag / ISO 7816-4"
        ),
        ApduCommandSpec(
            id = "select_cc_file",
            name = "Select Capability Container (EF.CC)",
            description = "Selects Capability Container file ID E103 after NDEF application selection.",
            hexCommand = "00 A4 00 0C 02 E1 03",
            standardReference = "NFC Forum Type 4 Tag"
        ),
        ApduCommandSpec(
            id = "read_cc_binary",
            name = "Read Binary Capability Container (15 B)",
            description = "Reads the 15-byte Capability Container descriptor from EF.CC.",
            hexCommand = "00 B0 00 00 0F",
            standardReference = "ISO/IEC 7816-4 READ BINARY"
        ),
        ApduCommandSpec(
            id = "desfire_get_version",
            name = "DESFire GET_VERSION (Part 1)",
            description = "Documented NXP wrapped native command to inspect DESFire hardware version metadata.",
            hexCommand = "90 60 00 00 00",
            standardReference = "NXP MIFARE DESFire Public Spec"
        ),
        ApduCommandSpec(
            id = "select_ppse",
            name = "Inspect Public Directory (2PAY.SYS.DDF01)",
            description = "Read-only public directory SELECT to inspect advertised ISO 7816-4 AIDs.",
            hexCommand = "00 A4 04 00 0E 32 50 41 59 2E 53 59 53 2E 44 44 46 30 31 00",
            standardReference = "ISO/IEC 7816-4 Directory Inquiry"
        )
    )

    // Safety policy: block destructive, key-modification, or unauthorized authentication mutation INS codes
    private val blockedInsBytes = setOf(
        0xD6, // UPDATE BINARY
        0xDC, // UPDATE RECORD
        0xE4, // DELETE FILE
        0xC4, // DESFire CHANGE KEY
        0xFC, // DESFire FORMAT PICC
        0x24, // CHANGE REFERENCE DATA
        0x2C  // RESET RETRY COUNTER
    )

    fun validateSafeReadOnlyApdu(hexInput: String): Result<ByteArray> {
        if (!HexUtils.isValidHex(hexInput)) {
            return Result.failure(IllegalArgumentException("APDU must contain valid even-length hexadecimal bytes."))
        }
        val bytes = HexUtils.hexToBytes(hexInput)
        if (bytes.size < 4) {
            return Result.failure(IllegalArgumentException("ISO 7816-4 APDU requires at least 4 header bytes (CLA INS P1 P2)."))
        }
        val ins = bytes[1].toInt() and 0xFF
        if (ins in blockedInsBytes) {
            return Result.failure(
                SecurityException(
                    "Instruction INS=0x${ins.toString(16).uppercase().padStart(2, '0')} is blocked in the read-only Protocol Research APDU viewer to prevent destructive or unauthorized mutations."
                )
            )
        }
        return Result.success(bytes)
    }

    fun decodeStatusWord(sw1: Int, sw2: Int): ApduStatusWord {
        val sw1Hex = sw1.and(0xFF).toString(16).uppercase().padStart(2, '0')
        val sw2Hex = sw2.and(0xFF).toString(16).uppercase().padStart(2, '0')
        val code = "$sw1Hex$sw2Hex"
        val (meaning, ok) = when {
            sw1 == 0x90 && sw2 == 0x00 -> "Normal execution (Success)" to true
            sw1 == 0x91 && sw2 == 0x00 -> "DESFire Operation OK" to true
            sw1 == 0x91 && sw2 == 0xAF -> "DESFire Additional Frame Available (Send 90 AF 00 00 00)" to true
            sw1 == 0x91 && sw2 == 0xAE -> "DESFire Authentication Error (Authorized Credential Required)" to false
            sw1 == 0x61 -> "Success with $sw2Hex additional response byte(s) available (GET RESPONSE)" to true
            sw1 == 0x62 && sw2 == 0x83 -> "Warning: Selected file invalidated" to false
            sw1 == 0x63 && (sw2 and 0xF0) == 0xC0 -> "Verification failed (${sw2 and 0x0F} retries remaining)" to false
            sw1 == 0x67 && sw2 == 0x00 -> "Wrong length (Lc / Le mismatch)" to false
            sw1 == 0x69 && sw2 == 0x82 -> "Security status not satisfied (Authentication required)" to false
            sw1 == 0x69 && sw2 == 0x83 -> "Authentication method blocked" to false
            sw1 == 0x69 && sw2 == 0x85 -> "Conditions of use not satisfied" to false
            sw1 == 0x6A && sw2 == 0x82 -> "File or application (AID) not found" to false
            sw1 == 0x6A && sw2 == 0x86 -> "Incorrect parameters P1-P2" to false
            sw1 == 0x6D && sw2 == 0x00 -> "Instruction code (INS) not supported or invalid" to false
            sw1 == 0x6E && sw2 == 0x00 -> "Class (CLA) not supported" to false
            else -> "ISO 7816-4 / Vendor status word 0x$code" to false
        }
        return ApduStatusWord(
            sw1Hex = sw1Hex,
            sw2Hex = sw2Hex,
            code = code,
            meaning = meaning,
            isSuccess = ok
        )
    }

    fun parseRawResponse(
        commandName: String,
        commandBytes: ByteArray,
        responseBytes: ByteArray,
        elapsedMs: Long,
        transportNote: String
    ): ApduExchangeResult {
        val (dataHex, sw) = if (responseBytes.size >= 2) {
            val data = responseBytes.copyOfRange(0, responseBytes.size - 2)
            val sw1 = responseBytes[responseBytes.size - 2].toInt() and 0xFF
            val sw2 = responseBytes[responseBytes.size - 1].toInt() and 0xFF
            HexUtils.bytesToHex(data) to decodeStatusWord(sw1, sw2)
        } else {
            HexUtils.bytesToHex(responseBytes) to ApduStatusWord("00", "00", "0000", "Truncated response (<2 bytes)", false)
        }

        return ApduExchangeResult(
            timestampMillis = System.currentTimeMillis(),
            commandName = commandName,
            commandHex = HexUtils.bytesToHex(commandBytes),
            claHex = (commandBytes[0].toInt() and 0xFF).toString(16).uppercase().padStart(2, '0'),
            insHex = (commandBytes[1].toInt() and 0xFF).toString(16).uppercase().padStart(2, '0'),
            p1Hex = (commandBytes[2].toInt() and 0xFF).toString(16).uppercase().padStart(2, '0'),
            p2Hex = (commandBytes[3].toInt() and 0xFF).toString(16).uppercase().padStart(2, '0'),
            responseDataHex = dataHex.ifBlank { "(No data payload)" },
            statusWord = sw,
            responseTimeMs = elapsedMs,
            transportNote = transportNote
        )
    }

    fun transceiveOverIsoDep(tag: Tag, commandName: String, hexCommand: String): Result<ApduExchangeResult> {
        val validated = validateSafeReadOnlyApdu(hexCommand).getOrElse { return Result.failure(it) }
        val isoDep = IsoDep.get(tag)
            ?: return Result.failure(IllegalStateException("Connected tag does not support ISO-DEP (ISO 14443-4)."))

        return runCatching {
            val start = SystemClock.elapsedRealtime()
            isoDep.connect()
            val response = isoDep.transceive(validated)
            val elapsed = (SystemClock.elapsedRealtime() - start).coerceAtLeast(1L)
            isoDep.close()
            parseRawResponse(
                commandName = commandName,
                commandBytes = validated,
                responseBytes = response,
                elapsedMs = elapsed,
                transportNote = "Live ISO-DEP Hardware Transceive"
            )
        }.onFailure {
            runCatching { isoDep.close() }
        }
    }

    /**
     * Generates a documented educational APDU response strictly for the Developer Simulation Lab
     * when no physical ISO-DEP tag is attached.
     */
    fun simulateDocumentedResponse(commandName: String, hexCommand: String): Result<ApduExchangeResult> {
        val validated = validateSafeReadOnlyApdu(hexCommand).getOrElse { return Result.failure(it) }
        val compact = HexUtils.bytesToHex(validated, "")
        val simulatedBytes = when {
            compact.startsWith("9060000000") -> HexUtils.hexToBytes("04 01 01 12 00 1A 05 91 AF")
            compact.startsWith("00A4040007D2760000850101") -> HexUtils.hexToBytes("90 00")
            compact.startsWith("00A4000C02E103") -> HexUtils.hexToBytes("90 00")
            compact.startsWith("00B000000F") -> HexUtils.hexToBytes("00 0F 20 00 3B 00 34 04 06 E1 04 04 00 00 00 90 00")
            compact.startsWith("00A404000E32504159") -> HexUtils.hexToBytes("6F 1C 84 0E 32 50 41 59 2E 53 59 53 2E 44 44 46 30 31 A5 0A BF 0C 07 61 05 4F 03 D2 76 00 90 00")
            else -> HexUtils.hexToBytes("6A 82")
        }
        return Result.success(
            parseRawResponse(
                commandName = commandName,
                commandBytes = validated,
                responseBytes = simulatedBytes,
                elapsedMs = 14L,
                transportNote = "DEV SIMULATION — Documented ISO 7816-4 Reference Frame"
            )
        )
    }
}
