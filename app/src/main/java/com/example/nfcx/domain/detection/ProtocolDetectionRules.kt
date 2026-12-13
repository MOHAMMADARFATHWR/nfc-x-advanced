package com.example.nfcx.domain.detection

import com.example.nfcx.domain.detection.IsoManufacturerRegistry.toHexByte
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.DetectionSignal
import com.example.nfcx.domain.model.NfcForumTagType
import com.example.nfcx.domain.model.NfcTechnology
import com.example.nfcx.domain.model.RawTagSnapshot

/**
 * Decodes ISO/IEC 14443-3A anti-collision frames (ATQA, SAK, ATS) into structured parameters.
 */
object Iso14443ADecoder {

    fun decodeParameters(snapshot: RawTagSnapshot, uidInfo: UidInspection): Map<String, String> {
        val details = linkedMapOf<String, String>()
        details["UID Structure"] = uidInfo.uidClassLabel

        val atqaBytes = snapshot.atqaHex?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        if (atqaBytes != null && atqaBytes.size == 2) {
            // Android NfcA.getAtqa() returns ATQA in transmission byte order (LSB first on Android, e.g., 44 00 or normalized 00 44)
            val b0 = atqaBytes[0].toInt() and 0xFF
            val b1 = atqaBytes[1].toInt() and 0xFF
            val codingByte = if (b0 == 0x00 || b0 == 0x03 || b0 == 0x0C) b1 else b0
            val uidSizeBits = (codingByte ushr 6) and 0x03
            val uidSizeDesc = when (uidSizeBits) {
                0 -> "Single (4B)"
                1 -> "Double (7B)"
                2 -> "Triple (10B)"
                else -> "RFU"
            }
            val bitFrameAnticollision = (codingByte and 0x1F) != 0
            details["ATQA Decoded"] = "0x${HexUtils.bytesToHex(atqaBytes, "")} (UID: $uidSizeDesc, Bit-Frame AC: $bitFrameAnticollision)"
        }

        val sakInt = snapshot.sakHex?.replace(Regex("[^0-9A-Fa-f]"), "")?.toIntOrNull(16)
        if (sakInt != null) {
            val cascadeIncomplete = (sakInt and 0x04) != 0
            val isoDepCompliant = (sakInt and 0x20) != 0
            val nfcDepCompliant = (sakInt and 0x40) != 0
            details["SAK Decoded"] = buildString {
                append("0x${sakInt.toHexByte()} (")
                append(if (isoDepCompliant) "ISO 14443-4 ISO-DEP" else "No ISO-DEP")
                if (nfcDepCompliant) append(", NFC-DEP P2P")
                if (cascadeIncomplete) append(", UID Cascade Incomplete")
                append(")")
            }
        }

        if (!snapshot.atsHex.isNullOrBlank()) {
            details["ATS / Historical"] = snapshot.atsHex
        }
        return details
    }
}

/**
 * Decodes ISO/IEC 14443-3B / 14443-4B (NFC-B) Application Data and Protocol Info fields.
 */
class Iso14443BRule : DetectionRule {
    override val ruleName: String = "ISO_14443_B_RULE"

    override fun evaluate(snapshot: RawTagSnapshot, uidInfo: UidInspection): DetectionCandidate? {
        if (!snapshot.techList.contains(NfcTechnology.NFC_B)) return null

        val signals = mutableListOf<DetectionSignal>()
        val details = linkedMapOf<String, String>()
        val commands = mutableSetOf("REQB / WUPB (0x05)", "ATTRIB (0x1D)", "HLTB (0x50)")

        details["PUPI (4B)"] = snapshot.uidHex
        val appData = snapshot.nfcBAppDataHex?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        if (appData != null && appData.size >= 4) {
            val afi = appData[0].toInt() and 0xFF
            val numApps = appData[3].toInt() and 0x0F
            details["NFC-B AFI"] = "0x${afi.toHexByte()} (Applications: $numApps)"
            signals += DetectionSignal(
                ruleId = "NFCB_APPDATA",
                category = "Protocol",
                weightDelta = 28,
                explanation = "ISO 14443-3B Application Data parsed (AFI=0x${afi.toHexByte()}, CRC_B/Apps=${HexUtils.bytesToHex(appData)})."
            )
        } else {
            signals += DetectionSignal(
                ruleId = "NFCB_PRESENT",
                category = "Protocol",
                weightDelta = 20,
                explanation = "NFC-B (ISO/IEC 14443-3B) carrier polling detected without full Application Data."
            )
        }

        var supportsIsoDep = snapshot.techList.contains(NfcTechnology.ISO_DEP)
        val protoInfo = snapshot.nfcBProtocolInfoHex?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        if (protoInfo != null && protoInfo.size >= 3) {
            val bitRateCap = protoInfo[0].toInt() and 0xFF
            val maxFrameIdx = (protoInfo[1].toInt() ushr 4) and 0x0F
            val protoType = protoInfo[1].toInt() and 0x0F
            val fwi = (protoInfo[2].toInt() ushr 4) and 0x0F
            val fscTable = intArrayOf(16, 24, 32, 40, 48, 64, 96, 128, 256)
            val maxFrameBytes = fscTable.getOrElse(maxFrameIdx) { 256 }
            val iso4Bit = (protoType and 0x01) != 0
            if (iso4Bit) supportsIsoDep = true

            details["NFC-B Protocol Info"] = "Max Frame=${maxFrameBytes}B, FWI=$fwi, ISO 14443-4=${iso4Bit}, BitRateFlags=0x${bitRateCap.toHexByte()}"
            signals += DetectionSignal(
                ruleId = "NFCB_PROTO_INFO",
                category = "Protocol",
                weightDelta = 26,
                isHardwareProof = iso4Bit && snapshot.techList.contains(NfcTechnology.ISO_DEP),
                explanation = "ISO 14443-3B Protocol Info confirms Max Frame Size ${maxFrameBytes}B, FWI=$fwi, ISO 14443-4 compliance=$iso4Bit."
            )
        }

        if (supportsIsoDep) {
            commands += listOf("ISO 7816-4 SELECT (0xA4)", "READ BINARY (0xB0)")
            signals += DetectionSignal(
                ruleId = "NFCB_ISODEP",
                category = "Consistency",
                weightDelta = 18,
                explanation = "ISO-DEP (ISO 14443-4) transport layer is active over NFC-B."
            )
        }

        return DetectionCandidate(
            family = if (supportsIsoDep) ChipFamily.ISO_14443_B_ISO_DEP else ChipFamily.NFC_B_CARD,
            forumType = NfcForumTagType.TYPE_4,
            priority = 70,
            commands = commands,
            protocolDetails = details,
            signals = signals
        )
    }
}

/**
 * Detects NXP NTAG213, NTAG215, NTAG216, and NTAG I2C Plus using GET_VERSION (0x60)
 * cross-checked against Page 3 Capability Container (CC) and UID manufacturer consistency.
 */
class NtagSeriesRule : DetectionRule {
    override val ruleName: String = "NTAG_SERIES_RULE"

    override fun evaluate(snapshot: RawTagSnapshot, uidInfo: UidInspection): DetectionCandidate? {
        if (!snapshot.techList.contains(NfcTechnology.NFC_A)) return null

        val versionBytes = snapshot.getVersionHex?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        val ccBytes = snapshot.readablePages[3]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        val normAtqa = normalizeAtqa(snapshot.atqaHex)
        val normSak = snapshot.sakHex?.replace(Regex("[^0-9A-Fa-f]"), "")?.uppercase()

        val hasNtagGetVersion = versionBytes != null && versionBytes.size == 8 &&
            (versionBytes[1].toInt() and 0xFF) == 0x04 &&
            (versionBytes[2].toInt() and 0xFF) == 0x04

        val hasNtagCc = ccBytes != null && ccBytes.size == 4 &&
            (ccBytes[0].toInt() and 0xFF) == 0xE1 &&
            (ccBytes[2].toInt() and 0xFF) in setOf(0x12, 0x3E, 0x6D)

        if (!hasNtagGetVersion && !(hasNtagCc && normSak == "00")) return null

        val signals = mutableListOf<DetectionSignal>()
        val details = Iso14443ADecoder.decodeParameters(snapshot, uidInfo).toMutableMap()
        val commands = mutableSetOf("READ (0x30)", "WRITE (0xA2)")

        var detectedFamily = ChipFamily.NTAG213

        if (hasNtagGetVersion) {
            val storageCode = versionBytes[6].toInt() and 0xFF
            val prodSubtype = versionBytes[3].toInt() and 0xFF
            val majorVer = versionBytes[4].toInt() and 0xFF
            val minorVer = versionBytes[5].toInt() and 0xFF

            detectedFamily = when (storageCode) {
                0x0F -> ChipFamily.NTAG213
                0x11 -> ChipFamily.NTAG215
                0x13 -> ChipFamily.NTAG216
                0x15 -> ChipFamily.NTAG_I2C
                else -> return null
            }

            details["GET_VERSION"] = "Vendor=0x04 (NXP), Prod=0x04 (NTAG), Subtype=0x${prodSubtype.toHexByte()}, Ver=$majorVer.$minorVer, Storage=0x${storageCode.toHexByte()}"
            commands += listOf("GET_VERSION (0x60)", "FAST_READ (0x3A)", "PWD_AUTH (0x1B)", "READ_SIG (0x3C)", "READ_CNT (0x39)")

            signals += DetectionSignal(
                ruleId = "NTAG_GET_VERSION",
                category = "HardwareProof",
                weightDelta = 48,
                isHardwareProof = true,
                explanation = "GET_VERSION (0x60) protocol response matches NXP ${detectedFamily.displayName} (Vendor 0x04, Product 0x04, Storage Code 0x${storageCode.toHexByte()}). Note: cryptographic silicon authenticity still requires ECC READ_SIG (0x3C) verification."
            )
        } else if (hasNtagCc) {
            val ccSize = ccBytes[2].toInt() and 0xFF
            detectedFamily = when (ccSize) {
                0x12 -> ChipFamily.NTAG213
                0x3E -> ChipFamily.NTAG215
                0x6D -> ChipFamily.NTAG216
                else -> ChipFamily.NTAG213
            }
            signals += DetectionSignal(
                ruleId = "NTAG_CC_HEURISTIC",
                category = "Protocol",
                weightDelta = 40,
                isHardwareProof = false,
                explanation = "Page 3 Capability Container (0x${ccSize.toHexByte()}) matches ${detectedFamily.displayName}, but GET_VERSION was not returned (Probable family identification only)."
            )
        }

        // Base ISO 14443-3A Type 2 alignment
        if (normAtqa == "0044" && normSak == "00") {
            signals += DetectionSignal(
                ruleId = "NTAG_ISO14443A",
                category = "Protocol",
                weightDelta = 24,
                explanation = "ATQA 0x0044 + SAK 0x00 aligns with ISO 14443-3A NFC Forum Type 2 anti-collision profile."
            )
        }

        // Cross-check Capability Container consistency against GET_VERSION (discrepancy evidence, not proof of cloning)
        if (ccBytes != null && ccBytes.size == 4 && (ccBytes[0].toInt() and 0xFF) == 0xE1) {
            val ccSize = ccBytes[2].toInt() and 0xFF
            val expectedCc = when (detectedFamily) {
                ChipFamily.NTAG213 -> 0x12
                ChipFamily.NTAG215 -> 0x3E
                ChipFamily.NTAG216 -> 0x6D
                else -> null
            }
            details["Capability Container"] = HexUtils.bytesToHex(ccBytes)
            if (expectedCc != null && ccSize == expectedCc) {
                signals += DetectionSignal(
                    ruleId = "NTAG_CC_MATCH",
                    category = "Consistency",
                    weightDelta = 14,
                    explanation = "Page 3 Capability Container size (0x${ccSize.toHexByte()}) matches ${detectedFamily.displayName} memory specification."
                )
            } else if (expectedCc != null && hasNtagGetVersion) {
                signals += DetectionSignal(
                    ruleId = "NTAG_CC_MISMATCH",
                    category = "Anomaly",
                    weightDelta = -22,
                    isAnomalyWarning = true,
                    explanation = "Fingerprint discrepancy evidence (not proof of cloning): GET_VERSION reports ${detectedFamily.displayName} (expected CC 0x${expectedCc.toHexByte()}), while Page 3 CC reports 0x${ccSize.toHexByte()}."
                )
            }
        }

        // Cross-check UID manufacturer byte & 7-byte length against standard NXP NTAG21x conventions
        if (uidInfo.manufacturerByte == 0x04 && uidInfo.lengthBytes == 7) {
            signals += DetectionSignal(
                ruleId = "NTAG_UID_CONSISTENT",
                category = "Consistency",
                weightDelta = 10,
                explanation = "7-byte UID with NXP manufacturer prefix 0x04 is consistent with standard NTAG21x allocation (UID alone does not prove genuine silicon)."
            )
        } else if (uidInfo.lengthBytes > 0) {
            signals += DetectionSignal(
                ruleId = "NTAG_UID_ANOMALY",
                category = "Anomaly",
                weightDelta = -18,
                isAnomalyWarning = true,
                explanation = "UID discrepancy evidence (not proof of cloning): Standard NXP NTAG21x uses a 7-byte 0x04 UID, observed ${uidInfo.uidClassLabel} (${uidInfo.manufacturerName})."
            )
        }

        return DetectionCandidate(
            family = detectedFamily,
            forumType = NfcForumTagType.TYPE_2,
            priority = if (hasNtagGetVersion) 100 else 65,
            commands = commands,
            protocolDetails = details,
            signals = signals
        )
    }
}

/**
 * Detects MIFARE Classic (Mini/1K/4K), MIFARE Plus, MIFARE Ultralight (Original/C/EV1),
 * and MIFARE DESFire (EV1/EV2/EV3) with strict separation between hardware-confirmed silicon
 * and ATQA/SAK probable matches.
 */
class MifareFamilyRule : DetectionRule {
    override val ruleName: String = "MIFARE_FAMILY_RULE"

    override fun evaluate(snapshot: RawTagSnapshot, uidInfo: UidInspection): DetectionCandidate? {
        if (!snapshot.techList.contains(NfcTechnology.NFC_A)) return null

        val normAtqa = normalizeAtqa(snapshot.atqaHex)
        val normSak = snapshot.sakHex?.replace(Regex("[^0-9A-Fa-f]"), "")?.uppercase()
        val versionBytes = snapshot.getVersionHex?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        val desfireBytes = snapshot.desfireVersionHex?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        val details = Iso14443ADecoder.decodeParameters(snapshot, uidInfo).toMutableMap()

        // 1. MIFARE DESFire (ISO-DEP + GET_VERSION or ATQA 0344 + SAK 20)
        if (snapshot.techList.contains(NfcTechnology.ISO_DEP) &&
            (desfireBytes != null || (normAtqa == "0344" && normSak == "20"))
        ) {
            val signals = mutableListOf<DetectionSignal>()
            val commands = mutableSetOf("ISO 7816-4 SELECT (0xA4)", "DESFire GET_VERSION (0x60)", "GET_APPLICATION_IDS (0x6A)")
            var family = ChipFamily.MIFARE_DESFIRE_EV2_EV3
            var capOverride: Int? = null

            if (desfireBytes != null && desfireBytes.size >= 7 && (desfireBytes[0].toInt() and 0xFF) == 0x04) {
                val majorVer = desfireBytes[3].toInt() and 0xFF
                val storageByte = desfireBytes[5].toInt() and 0xFF
                family = if (majorVer >= 0x12) ChipFamily.MIFARE_DESFIRE_EV2_EV3 else ChipFamily.MIFARE_DESFIRE_EV1
                capOverride = when (storageByte) {
                    0x16 -> 2048
                    0x18 -> 4096
                    0x1A -> 8192
                    0x1C -> 16384
                    0x1E -> 32768
                    else -> null
                }
                details["DESFire GET_VERSION"] = buildString {
                    append("Vendor=0x04, HW Major=0x${majorVer.toHexByte()}, StorageCode=0x${storageByte.toHexByte()}")
                    if (desfireBytes.size >= 14) {
                        val swMajor = desfireBytes[10].toInt() and 0xFF
                        val swMinor = desfireBytes[11].toInt() and 0xFF
                        append(", SW=${swMajor.toHexByte()}.${swMinor.toHexByte()}")
                    }
                    if (desfireBytes.size >= 28) {
                        val prodWeek = desfireBytes[26].toInt() and 0xFF
                        val prodYear = desfireBytes[27].toInt() and 0xFF
                        append(", Prod=W${prodWeek.toHexByte()}/20${prodYear.toHexByte()}")
                    }
                }
                signals += DetectionSignal(
                    ruleId = "DESFIRE_GET_VERSION",
                    category = "HardwareProof",
                    weightDelta = 52,
                    isHardwareProof = true,
                    explanation = if (desfireBytes.size >= 28) {
                        "DESFire 3-frame GET_VERSION (90 60 -> 90 AF -> 90 AF, 28 B) confirmed ${family.displayName} (HW Major 0x${majorVer.toHexByte()})."
                    } else {
                        "DESFire wrapped GET_VERSION (90 60 00 00 00) confirmed ${family.displayName} (HW Major 0x${majorVer.toHexByte()})."
                    }
                )
            } else {
                signals += DetectionSignal(
                    ruleId = "DESFIRE_ATQA_SAK",
                    category = "Protocol",
                    weightDelta = 42,
                    isHardwareProof = false,
                    explanation = "ATQA 0x0344 + SAK 0x20 + ISO-DEP indicate MIFARE DESFire family, but GET_VERSION was not returned (Probable only)."
                )
            }
            signals += DetectionSignal(
                ruleId = "DESFIRE_ISODEP",
                category = "Protocol",
                weightDelta = 26,
                explanation = "ISO 14443-4 (ISO-DEP) transport layer verified."
            )
            if (uidInfo.manufacturerByte == 0x04 && uidInfo.lengthBytes == 7) {
                signals += DetectionSignal(
                    ruleId = "DESFIRE_UID",
                    category = "Consistency",
                    weightDelta = 12,
                    explanation = "7-byte NXP UID (0x04) matches DESFire silicon specification."
                )
            }
            return DetectionCandidate(
                family = family,
                forumType = NfcForumTagType.TYPE_4,
                priority = 96,
                capacityOverrideBytes = capOverride,
                commands = commands,
                protocolDetails = details,
                signals = signals
            )
        }

        // 2. MIFARE Ultralight EV1 confirmed via GET_VERSION (Vendor 0x04, Product Type 0x03)
        if (versionBytes != null && versionBytes.size == 8 &&
            (versionBytes[1].toInt() and 0xFF) == 0x04 &&
            (versionBytes[2].toInt() and 0xFF) == 0x03
        ) {
            val storage = versionBytes[6].toInt() and 0xFF
            val family = if (storage == 0x0E) ChipFamily.MIFARE_ULTRALIGHT_EV1_128B else ChipFamily.MIFARE_ULTRALIGHT_EV1
            details["GET_VERSION"] = "Vendor=0x04 (NXP), Prod=0x03 (Ultralight EV1), Storage=0x${storage.toHexByte()}"
            return DetectionCandidate(
                family = family,
                forumType = NfcForumTagType.TYPE_2,
                priority = 95,
                commands = setOf("GET_VERSION (0x60)", "READ (0x30)", "FAST_READ (0x3A)", "WRITE (0xA2)", "PWD_AUTH (0x1B)", "READ_CNT (0x39)"),
                protocolDetails = details,
                signals = listOf(
                    DetectionSignal("UL_EV1_GET_VERSION", "HardwareProof", 50, isHardwareProof = true, explanation = "GET_VERSION (0x60) confirmed ${family.displayName} (Product 0x03, Storage 0x${storage.toHexByte()})."),
                    DetectionSignal("UL_EV1_ISO14443A", "Protocol", 26, explanation = "ISO 14443-3A Type 2 profile confirmed (ATQA 0x${normAtqa ?: "0044"}, SAK 0x${normSak ?: "00"})."),
                    DetectionSignal("UL_EV1_UID", "Consistency", if (uidInfo.manufacturerByte == 0x04) 14 else -12, isAnomalyWarning = uidInfo.manufacturerByte != 0x04, explanation = if (uidInfo.manufacturerByte == 0x04) "7-byte NXP UID consistent with Ultralight EV1." else "UID manufacturer (${uidInfo.manufacturerName}) does not match NXP 0x04.")
                )
            )
        }

        // 3. MIFARE Plus (SAK 0x10 / 0x11 or ATQA 0044 + SAK 20 without DESFire)
        if (normSak in setOf("10", "11") || (normAtqa in setOf("0004", "0044", "0002", "0042") && normSak == "20" && !snapshot.techList.contains(NfcTechnology.MIFARE_CLASSIC))) {
            return DetectionCandidate(
                family = ChipFamily.MIFARE_PLUS,
                forumType = NfcForumTagType.TYPE_4,
                priority = 80,
                commands = setOf("ISO 14443-4 RATS", "AES Mutual Auth (Authorized Key Required)"),
                protocolDetails = details,
                signals = listOf(
                    DetectionSignal("MF_PLUS_SAK", "Protocol", 46, isHardwareProof = false, explanation = "ATQA 0x${normAtqa ?: "????"} + SAK 0x$normSak matches NXP MIFARE Plus Security Level profile (Probable; genuineness requires authorized AES verification)."),
                    DetectionSignal("MF_PLUS_ISO", "Consistency", 22, explanation = "ISO 14443-A anti-collision parameters aligned with MIFARE Plus.")
                )
            )
        }

        // 4. MIFARE Classic (Mini, 1K, 4K) — ALWAYS PROBABLE because SAK 08/09/18 is widely cloned!
        val isMfc = snapshot.techList.contains(NfcTechnology.MIFARE_CLASSIC) || normSak in setOf("08", "09", "18", "88")
        if (isMfc) {
            val size = snapshot.mifareClassicSizeBytes
            val family = when {
                size == 320 || normSak == "09" -> ChipFamily.MIFARE_CLASSIC_MINI
                size == 4096 || normSak == "18" || normAtqa == "0002" || normAtqa == "0042" -> ChipFamily.MIFARE_CLASSIC_4K
                else -> ChipFamily.MIFARE_CLASSIC_1K
            }
            val signals = mutableListOf(
                DetectionSignal(
                    ruleId = "MFC_ATQA_SAK",
                    category = "Protocol",
                    weightDelta = 44,
                    isHardwareProof = false,
                    explanation = "ATQA 0x${normAtqa ?: "????"} + SAK 0x${normSak ?: "??"} matches ${family.displayName}. ATQA/SAK alone cannot prove genuine NXP silicon."
                )
            )
            if (snapshot.techList.contains(NfcTechnology.MIFARE_CLASSIC)) {
                signals += DetectionSignal(
                    ruleId = "MFC_ANDROID_HW",
                    category = "Consistency",
                    weightDelta = 28,
                    explanation = "Android NFC controller exposed native MifareClassic technology (${snapshot.mifareClassicSectorCount ?: "?"} sectors, ${snapshot.mifareClassicSizeBytes ?: "?"} B)."
                )
            } else {
                signals += DetectionSignal(
                    ruleId = "MFC_NO_HW_TECH",
                    category = "Protocol",
                    weightDelta = 16,
                    explanation = "Classified from ISO 14443-3A ATQA/SAK without native Android MifareClassic controller support."
                )
            }
            if (normSak == "88") {
                signals += DetectionSignal(
                    ruleId = "MFC_COMPAT_SILICON",
                    category = "Anomaly",
                    weightDelta = -8,
                    isAnomalyWarning = true,
                    explanation = "Discrepancy note (not proof of cloning): SAK 0x88 typically indicates Infineon or compatible MIFARE Classic 1K silicon rather than standard NXP SAK 0x08."
                )
            }
            return DetectionCandidate(
                family = family,
                forumType = NfcForumTagType.PROPRIETARY_MIFARE_CLASSIC,
                priority = 85,
                capacityOverrideBytes = size,
                commands = setOf("AUTH_KEY_A (0x60)", "AUTH_KEY_B (0x61)", "READ_BLOCK (0x30)", "WRITE_BLOCK (0xA0)"),
                protocolDetails = details,
                signals = signals
            )
        }

        // 5. MIFARE Ultralight / Ultralight C fallback (SAK 00, ATQA 0044, no NTAG GET_VERSION)
        if (snapshot.techList.contains(NfcTechnology.MIFARE_ULTRALIGHT) || (normAtqa == "0044" && normSak == "00")) {
            val isUltralightC = snapshot.mifareUltralightType == 2
            val family = if (isUltralightC) ChipFamily.MIFARE_ULTRALIGHT_C else ChipFamily.MIFARE_ULTRALIGHT
            val signals = mutableListOf(
                DetectionSignal(
                    ruleId = "UL_TYPE2",
                    category = "Protocol",
                    weightDelta = 42,
                    isHardwareProof = false,
                    explanation = "ATQA 0x${normAtqa ?: "0044"} + SAK 0x00 indicates ISO 14443-3A Type 2 (${family.displayName}); GET_VERSION unsupported or absent."
                ),
                DetectionSignal(
                    ruleId = "UL_TECH_MATCH",
                    category = "Consistency",
                    weightDelta = if (isUltralightC) 26 else 22,
                    explanation = if (isUltralightC) "Android MifareUltralight reported TYPE_ULTRALIGHT_C (3DES authentication capable)." else "Android MifareUltralight Type 2 interface active."
                )
            )
            val cmds = if (isUltralightC) {
                setOf("READ (0x30)", "WRITE (0xA2)", "3DES AUTHENTICATE (0x1A)")
            } else {
                setOf("READ (0x30)", "WRITE (0xA2)")
            }
            return DetectionCandidate(
                family = family,
                forumType = NfcForumTagType.TYPE_2,
                priority = 60,
                commands = cmds,
                protocolDetails = details,
                signals = signals
            )
        }

        return null
    }
}

/**
 * Fallback rules for NFC Forum Type 1 (Topaz), Type 3 (FeliCa), Type 4 (Generic ISO-DEP),
 * and Type 5 (ISO 15693 / NFC-V).
 */
class MultiProtocolFallbackRule : DetectionRule {
    override val ruleName: String = "MULTI_PROTOCOL_FALLBACK_RULE"

    override fun evaluate(snapshot: RawTagSnapshot, uidInfo: UidInspection): DetectionCandidate? {
        val normAtqa = normalizeAtqa(snapshot.atqaHex)

        // NFC Forum Type 1 (Broadcom Topaz): ATQA 0C00
        if (snapshot.techList.contains(NfcTechnology.NFC_A) && normAtqa == "0C00") {
            return DetectionCandidate(
                family = ChipFamily.TOPAZ_TYPE1,
                forumType = NfcForumTagType.TYPE_1,
                priority = 75,
                commands = setOf("RID (0x78)", "RALL (0x00)", "READ (0x01)", "WRITE-E (0x53)"),
                protocolDetails = Iso14443ADecoder.decodeParameters(snapshot, uidInfo),
                signals = listOf(
                    DetectionSignal("TYPE1_ATQA", "Protocol", 48, explanation = "ATQA 0x0C00 uniquely indicates NFC Forum Type 1 (Topaz) anti-collision frame."),
                    DetectionSignal("TYPE1_UID", "Consistency", 24, explanation = "Topaz RID protocol detected over ISO 14443-3A.")
                )
            )
        }

        // ISO-DEP Generic Type 4 Smart Card (over NFC-A)
        if (snapshot.techList.contains(NfcTechnology.ISO_DEP) && !snapshot.techList.contains(NfcTechnology.NFC_B)) {
            val signals = mutableListOf(
                DetectionSignal("ISODEP_T4", "Protocol", 50, explanation = "ISO-DEP (ISO 14443-4) active over ISO 14443-3A."),
                DetectionSignal("ISODEP_NDEF_SEL", "Consistency", if (snapshot.ndefAppSelectable == true) 26 else 18, explanation = if (snapshot.ndefAppSelectable == true) "NFC Forum Type 4 NDEF Application AID (D2760000850101) confirmed selectable." else "Smart card ISO 7816-4 APDU channel active.")
            )
            return DetectionCandidate(
                family = ChipFamily.ISO_DEP_TYPE4,
                forumType = NfcForumTagType.TYPE_4,
                priority = 55,
                commands = setOf("ISO 7816-4 SELECT (0xA4)", "READ BINARY (0xB0)"),
                protocolDetails = Iso14443ADecoder.decodeParameters(snapshot, uidInfo),
                signals = signals
            )
        }

        // NFC-F (Sony FeliCa / NFC Forum Type 3)
        if (snapshot.techList.contains(NfcTechnology.NFC_F)) {
            return DetectionCandidate(
                family = ChipFamily.FELICA,
                forumType = NfcForumTagType.TYPE_3,
                priority = 80,
                commands = setOf("POLLING (0x00)", "CHECK / READ (0x06)", "UPDATE (0x08)"),
                protocolDetails = mapOf(
                    "System Code" to (snapshot.felicaSystemCodeHex ?: "N/A"),
                    "PMm (Manufacturer)" to (snapshot.felicaManufacturerHex ?: "N/A")
                ),
                signals = listOf(
                    DetectionSignal("FELICA_POLL", "HardwareProof", 56, isHardwareProof = true, explanation = "NFC-F (JIS X 6319-4) polling confirmed FeliCa System Code ${snapshot.felicaSystemCodeHex ?: "N/A"}."),
                    DetectionSignal("FELICA_PMM", "Consistency", 30, explanation = "FeliCa 8-byte PMm timing descriptor received.")
                )
            )
        }

        // NFC-V (ISO 15693 / NFC Forum Type 5)
        if (snapshot.techList.contains(NfcTechnology.NFC_V)) {
            val blockCount = snapshot.iso15693BlockCount
            val blockSize = snapshot.iso15693BlockSize
            val hasSysInfo = blockCount != null && blockSize != null
            val cap = if (blockCount != null && blockSize != null) blockCount * blockSize else null
            return DetectionCandidate(
                family = ChipFamily.ISO_15693_SLIX,
                forumType = NfcForumTagType.TYPE_5,
                priority = 80,
                capacityOverrideBytes = cap,
                commands = setOf("INVENTORY (0x01)", "READ_SINGLE_BLOCK (0x20)", "GET_SYSTEM_INFO (0x2B)"),
                protocolDetails = mapOf(
                    "DSFID" to (snapshot.iso15693DsfIdHex ?: "N/A"),
                    "Response Flags" to (snapshot.iso15693ResponseFlagsHex ?: "N/A"),
                    "Block Geometry" to if (hasSysInfo) "${snapshot.iso15693BlockCount} blocks × ${snapshot.iso15693BlockSize} B" else "Unavailable"
                ),
                signals = listOf(
                    DetectionSignal("ISO15693_INV", "Protocol", 46, isHardwareProof = hasSysInfo, explanation = "ISO/IEC 15693 (NFC-V) inventory detected with ${uidInfo.manufacturerName} UID."),
                    DetectionSignal("ISO15693_SYSINFO", "Consistency", if (hasSysInfo) 40 else 24, isHardwareProof = hasSysInfo, explanation = if (hasSysInfo) "GET_SYSTEM_INFORMATION (0x2B) confirmed ${snapshot.iso15693BlockCount} blocks × ${snapshot.iso15693BlockSize} B." else "System Information block geometry not returned.")
                )
            )
        }

        return null
    }
}

internal fun normalizeAtqa(raw: String?): String? {
    val clean = raw?.replace(Regex("[^0-9A-Fa-f]"), "")?.uppercase() ?: return null
    if (clean.length != 4) return clean
    // Normalize Android NfcA.atqa byte order (e.g., 4400 -> 0044, 0400 -> 0004, 4403 -> 0344)
    return when (clean) {
        "4400" -> "0044"
        "0400" -> "0004"
        "0200" -> "0002"
        "4200" -> "0042"
        "4403" -> "0344"
        "000C" -> "0C00"
        else -> clean
    }
}
