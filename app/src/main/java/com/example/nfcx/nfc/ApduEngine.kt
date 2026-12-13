package com.example.nfcx.nfc

import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.os.SystemClock
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.ApduCommandSpec
import com.example.nfcx.domain.model.ApduExchangeResult
import com.example.nfcx.domain.model.ApduStatusWord

/**
 * Validated structural parse of an ISO/IEC 7816-4 short-length Command APDU.
 */
data class ParsedCommandApdu(
    val cla: Int,
    val ins: Int,
    val p1: Int,
    val p2: Int,
    val lc: Int?,
    val data: ByteArray,
    val le: Int?,
    val rawBytes: ByteArray
)

/**
 * Explicit read-only APDU allowlist policy rule.
 * Unknown commands are rejected by default.
 */
data class AllowedReadOnlyApduRule(
    val id: String,
    val description: String,
    val allowedCla: Set<Int>,
    val ins: Int,
    val p1Validator: (Int) -> Boolean,
    val p2Validator: (Int) -> Boolean,
    val requireData: Boolean,
    val allowData: Boolean,
    val maxDataLength: Int
)

/**
 * Safe ISO/IEC 7816-4 APDU inspection, strict default-deny allowlist validator,
 * ISO 7816-4 length parser, SW1/SW2 status-word classifier, and authorized IsoDep runner.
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
            id = "desfire_additional_frame",
            name = "DESFire ADDITIONAL FRAME (0xAF)",
            description = "Requests next frame of a multi-part read-only DESFire response (e.g. GET_VERSION).",
            hexCommand = "90 AF 00 00 00",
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

    /**
     * Explicit default-deny allowlist of non-destructive, read-only ISO 7816-4 / DESFire inspection commands.
     * Any command not matching one of these exact CLA/INS/P1/P2/payload rules is rejected.
     */
    private val readOnlyAllowlist: List<AllowedReadOnlyApduRule> = listOf(
        AllowedReadOnlyApduRule(
            id = "ISO_SELECT_BY_AID_OR_FILE",
            description = "ISO 7816-4 SELECT (INS 0xA4) by DF/AID (P1=04) or EF ID (P1=00/02)",
            allowedCla = setOf(0x00),
            ins = 0xA4,
            p1Validator = { it in setOf(0x00, 0x02, 0x04) },
            p2Validator = { it in setOf(0x00, 0x0C) },
            requireData = true,
            allowData = true,
            maxDataLength = 16
        ),
        AllowedReadOnlyApduRule(
            id = "ISO_READ_BINARY",
            description = "ISO 7816-4 READ BINARY (INS 0xB0)",
            allowedCla = setOf(0x00),
            ins = 0xB0,
            p1Validator = { it in 0x00..0x7F },
            p2Validator = { it in 0x00..0xFF },
            requireData = false,
            allowData = false,
            maxDataLength = 0
        ),
        AllowedReadOnlyApduRule(
            id = "ISO_READ_RECORD",
            description = "ISO 7816-4 READ RECORD (INS 0xB2)",
            allowedCla = setOf(0x00),
            ins = 0xB2,
            p1Validator = { it in 0x01..0xFF },
            p2Validator = { (it and 0x07) == 0x04 }, // P2 mode: read exact record from SFI
            requireData = false,
            allowData = false,
            maxDataLength = 0
        ),
        AllowedReadOnlyApduRule(
            id = "ISO_GET_RESPONSE",
            description = "ISO 7816-4 GET RESPONSE (INS 0xC0)",
            allowedCla = setOf(0x00),
            ins = 0xC0,
            p1Validator = { it == 0x00 },
            p2Validator = { it == 0x00 },
            requireData = false,
            allowData = false,
            maxDataLength = 0
        ),
        AllowedReadOnlyApduRule(
            id = "ISO_GET_DATA",
            description = "ISO 7816-4 GET DATA (INS 0xCA)",
            allowedCla = setOf(0x00, 0x80),
            ins = 0xCA,
            p1Validator = { it in 0x00..0xFF },
            p2Validator = { it in 0x00..0xFF },
            requireData = false,
            allowData = false,
            maxDataLength = 0
        ),
        AllowedReadOnlyApduRule(
            id = "DESFIRE_GET_VERSION",
            description = "NXP DESFire Wrapped GET_VERSION (90 60 00 00 00)",
            allowedCla = setOf(0x90),
            ins = 0x60,
            p1Validator = { it == 0x00 },
            p2Validator = { it == 0x00 },
            requireData = false,
            allowData = false,
            maxDataLength = 0
        ),
        AllowedReadOnlyApduRule(
            id = "DESFIRE_ADDITIONAL_FRAME",
            description = "NXP DESFire Wrapped ADDITIONAL_FRAME (90 AF 00 00 00)",
            allowedCla = setOf(0x90),
            ins = 0xAF,
            p1Validator = { it == 0x00 },
            p2Validator = { it == 0x00 },
            requireData = false,
            allowData = false,
            maxDataLength = 0
        ),
        AllowedReadOnlyApduRule(
            id = "DESFIRE_GET_APPLICATION_IDS",
            description = "NXP DESFire Wrapped GET_APPLICATION_IDS (90 6A 00 00 00)",
            allowedCla = setOf(0x90),
            ins = 0x6A,
            p1Validator = { it == 0x00 },
            p2Validator = { it == 0x00 },
            requireData = false,
            allowData = false,
            maxDataLength = 0
        )
    )

    /**
     * Parses and structurally validates ISO/IEC 7816-4 Case 1, Case 2S, Case 3S, and Case 4S APDUs.
     * Rejects malformed Lc/Le framing or trailing unexpected bytes.
     */
    fun parseCommandStructure(bytes: ByteArray): Result<ParsedCommandApdu> {
        if (bytes.size < 4) {
            return Result.failure(IllegalArgumentException("ISO 7816-4 APDU requires at least 4 header bytes (CLA INS P1 P2)."))
        }
        val cla = bytes[0].toInt() and 0xFF
        val ins = bytes[1].toInt() and 0xFF
        val p1 = bytes[2].toInt() and 0xFF
        val p2 = bytes[3].toInt() and 0xFF

        // Case 1: 4 bytes (Header only)
        if (bytes.size == 4) {
            return Result.success(ParsedCommandApdu(cla, ins, p1, p2, null, ByteArray(0), null, bytes))
        }
        // Case 2S: 5 bytes (Header + Le)
        if (bytes.size == 5) {
            val le = bytes[4].toInt() and 0xFF
            return Result.success(ParsedCommandApdu(cla, ins, p1, p2, null, ByteArray(0), le, bytes))
        }

        // Case 3S or 4S: Header + Lc + Data [+ Le]
        val lc = bytes[4].toInt() and 0xFF
        if (lc == 0) {
            return Result.failure(IllegalArgumentException("Extended-length APDUs (Lc=0x00) are not permitted in the read-only inspector."))
        }
        val expectedCase3 = 5 + lc
        val expectedCase4 = 5 + lc + 1
        return when (bytes.size) {
            expectedCase3 -> {
                val data = bytes.copyOfRange(5, 5 + lc)
                Result.success(ParsedCommandApdu(cla, ins, p1, p2, lc, data, null, bytes))
            }
            expectedCase4 -> {
                val data = bytes.copyOfRange(5, 5 + lc)
                val le = bytes[5 + lc].toInt() and 0xFF
                Result.success(ParsedCommandApdu(cla, ins, p1, p2, lc, data, le, bytes))
            }
            else -> Result.failure(
                IllegalArgumentException(
                    "Invalid APDU length: Lc=$lc expects $expectedCase3 bytes (Case 3) or $expectedCase4 bytes (Case 4), got ${bytes.size}."
                )
            )
        }
    }

    /**
     * Validates a hex APDU against the strict read-only allowlist.
     * Unknown CLA/INS/P1/P2 combinations and invalid payload structures are rejected by default.
     */
    fun validateSafeReadOnlyApdu(hexInput: String): Result<ByteArray> {
        if (!HexUtils.isValidHex(hexInput)) {
            return Result.failure(IllegalArgumentException("APDU must contain valid even-length hexadecimal bytes."))
        }
        val bytes = HexUtils.hexToBytes(hexInput)
        val parsed = parseCommandStructure(bytes).getOrElse { return Result.failure(it) }

        val matchingRule = readOnlyAllowlist.firstOrNull { rule ->
            parsed.cla in rule.allowedCla && parsed.ins == rule.ins
        } ?: return Result.failure(
            SecurityException(
                "Rejected by default-deny allowlist: CLA=0x${hexByte(parsed.cla)} INS=0x${hexByte(parsed.ins)} is not an allowlisted read-only diagnostic command."
            )
        )

        if (!matchingRule.p1Validator(parsed.p1) || !matchingRule.p2Validator(parsed.p2)) {
            return Result.failure(
                SecurityException(
                    "Rejected parameter bytes P1=0x${hexByte(parsed.p1)} P2=0x${hexByte(parsed.p2)} for ${matchingRule.id}."
                )
            )
        }
        if (matchingRule.requireData && parsed.data.isEmpty()) {
            return Result.failure(
                IllegalArgumentException("Command ${matchingRule.id} requires command data (Lc + Data).")
            )
        }
        if (!matchingRule.allowData && parsed.data.isNotEmpty()) {
            return Result.failure(
                SecurityException("Command ${matchingRule.id} does not permit request payload data in read-only mode.")
            )
        }
        if (parsed.data.size > matchingRule.maxDataLength) {
            return Result.failure(
                SecurityException("Payload length ${parsed.data.size} B exceeds maximum ${matchingRule.maxDataLength} B for ${matchingRule.id}.")
            )
        }

        return Result.success(parsed.rawBytes)
    }

    fun decodeStatusWord(sw1: Int, sw2: Int): ApduStatusWord {
        val sw1Hex = hexByte(sw1)
        val sw2Hex = hexByte(sw2)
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
            claHex = hexByte(commandBytes[0].toInt()),
            insHex = hexByte(commandBytes[1].toInt()),
            p1Hex = hexByte(commandBytes[2].toInt()),
            p2Hex = hexByte(commandBytes[3].toInt()),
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

    fun simulateDocumentedResponse(commandName: String, hexCommand: String): Result<ApduExchangeResult> {
        val validated = validateSafeReadOnlyApdu(hexCommand).getOrElse { return Result.failure(it) }
        val compact = HexUtils.bytesToHex(validated, "")
        val simulatedBytes = when {
            compact.startsWith("9060000000") -> HexUtils.hexToBytes("04 01 01 12 00 1A 05 91 AF")
            compact.startsWith("90AF000000") -> HexUtils.hexToBytes("04 01 01 02 00 1A 05 91 AF")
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

    private fun hexByte(value: Int): String = value.and(0xFF).toString(16).uppercase().padStart(2, '0')
}
