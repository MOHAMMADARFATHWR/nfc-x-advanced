package com.example.nfcx.domain.detection

import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.DetectionSignal
import com.example.nfcx.domain.model.NfcForumTagType
import com.example.nfcx.domain.model.NfcTechnology
import com.example.nfcx.domain.model.RawTagSnapshot

/**
 * Intermediate candidate emitted by an individual protocol or chip-family detection rule.
 */
data class DetectionCandidate(
    val family: ChipFamily,
    val forumType: NfcForumTagType,
    val priority: Int,
    val capacityOverrideBytes: Int? = null,
    val commands: Set<String> = emptySet(),
    val protocolDetails: Map<String, String> = emptyMap(),
    val signals: List<DetectionSignal> = emptyList()
)

/**
 * Contract for modular, stateless NFC classification rules.
 */
interface DetectionRule {
    val ruleName: String
    fun evaluate(snapshot: RawTagSnapshot, uidInfo: UidInspection): DetectionCandidate?
}

/**
 * Parsed ISO/IEC 14443-3A / 15693 / 7816-6 UID inspection result.
 */
data class UidInspection(
    val bytes: ByteArray,
    val lengthBytes: Int,
    val isRandomUid: Boolean,
    val isIso15693Uid: Boolean,
    val manufacturerByte: Int?,
    val manufacturerName: String,
    val uidClassLabel: String
)

/**
 * ISO/IEC 7816-6 IC Manufacturer Registry with Random UID (RID 0x08) and ISO 15693 (0xE0) handling.
 */
object IsoManufacturerRegistry {

    private val manufacturers: Map<Int, String> = mapOf(
        0x01 to "Motorola",
        0x02 to "STMicroelectronics",
        0x03 to "Hitachi",
        0x04 to "NXP Semiconductors",
        0x05 to "Infineon Technologies",
        0x06 to "Cylink",
        0x07 to "Texas Instruments",
        0x08 to "Fujitsu",
        0x09 to "Matsushita",
        0x0A to "NEC",
        0x0B to "Oki Electric",
        0x0C to "Toshiba",
        0x0D to "Mitsubishi Electric",
        0x0E to "Samsung Electronics",
        0x0F to "Hynix",
        0x10 to "LG Semiconductors",
        0x16 to "EM Microelectronic",
        0x1D to "Fudan Microelectronics",
        0x2B to "Maxim Integrated",
        0x33 to "AMIC",
        0x48 to "Fudan Microelectronics (Compatible Silicon)"
    )

    fun inspect(snapshot: RawTagSnapshot): UidInspection {
        val bytes = runCatching { HexUtils.hexToBytes(snapshot.uidHex) }.getOrDefault(ByteArray(0))
        if (bytes.isEmpty()) {
            return UidInspection(
                bytes = bytes,
                lengthBytes = 0,
                isRandomUid = false,
                isIso15693Uid = false,
                manufacturerByte = null,
                manufacturerName = "Unavailable (No UID)",
                uidClassLabel = "Missing UID"
            )
        }

        val isFelica = snapshot.techList.contains(NfcTechnology.NFC_F)
        if (isFelica) {
            return UidInspection(
                bytes = bytes,
                lengthBytes = bytes.size,
                isRandomUid = false,
                isIso15693Uid = false,
                manufacturerByte = null,
                manufacturerName = "Sony / FeliCa Consortium",
                uidClassLabel = "8-Byte FeliCa IDm"
            )
        }

        // ISO 15693 (NFC-V) uses 8-byte UIDs where MSB (first or last depending on byte order) is 0xE0
        val isIso15693 = snapshot.techList.contains(NfcTechnology.NFC_V) && bytes.size == 8
        if (isIso15693) {
            val mfgByte = if ((bytes[0].toInt() and 0xFF) == 0xE0) {
                bytes[1].toInt() and 0xFF
            } else {
                bytes[6].toInt() and 0xFF
            }
            val name = manufacturers[mfgByte] ?: "Unknown IC Vendor (0x${mfgByte.toHexByte()})"
            return UidInspection(
                bytes = bytes,
                lengthBytes = 8,
                isRandomUid = false,
                isIso15693Uid = true,
                manufacturerByte = mfgByte,
                manufacturerName = name,
                uidClassLabel = "ISO 15693 64-bit UID"
            )
        }

        val firstByte = bytes[0].toInt() and 0xFF
        // ISO 14443-3A 4-byte UIDs starting with 0x08 are Random IDs (RID) per ISO/IEC 14443-3
        val isRandom = bytes.size == 4 && firstByte == 0x08 && snapshot.techList.contains(NfcTechnology.NFC_A)
        val uidClass = when (bytes.size) {
            4 -> if (isRandom) "4-Byte Random UID (RID, 0x08)" else "4-Byte Single-Size UID (NUID)"
            7 -> "7-Byte Double-Size UID"
            10 -> "10-Byte Triple-Size UID"
            else -> "${bytes.size}-Byte Proprietary Identifier"
        }

        val mfgName = when {
            isRandom -> "Random UID (ISO 14443-3 RID — Manufacturer Masked)"
            snapshot.techList.contains(NfcTechnology.NFC_B) && !snapshot.techList.contains(NfcTechnology.NFC_A) ->
                "ISO 14443-B PUPI (Manufacturer Not Encoded in PUPI)"
            else -> manufacturers[firstByte] ?: "Unknown Manufacturer (0x${firstByte.toHexByte()})"
        }

        return UidInspection(
            bytes = bytes,
            lengthBytes = bytes.size,
            isRandomUid = isRandom,
            isIso15693Uid = false,
            manufacturerByte = if (isRandom) null else firstByte,
            manufacturerName = mfgName,
            uidClassLabel = uidClass
        )
    }

    internal fun Int.toHexByte(): String = and(0xFF).toString(16).uppercase().padStart(2, '0')
}
