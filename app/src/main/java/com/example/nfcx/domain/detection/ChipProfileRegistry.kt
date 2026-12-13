package com.example.nfcx.domain.detection

import com.example.nfcx.domain.model.ChipFamily

/**
 * Documented per-chip specification describing memory geometry, lock-bit page addresses,
 * authentication model, replacement migration target, and known hardware limitations.
 * Centralizing chip metadata prevents NTAG-specific assumptions from leaking into other NFC families.
 */
data class ChipProfile(
    val family: ChipFamily,
    val manufacturer: String,
    val datasheetReference: String,
    val totalPages: Int,
    val pageSizeBytes: Int,
    val userStartPage: Int?,
    val userEndPage: Int?,
    val staticLockPage: Int?,
    val dynamicLockPage: Int?,
    val cfg0Page: Int?,
    val cfg1Page: Int?,
    val pwdPage: Int?,
    val packPage: Int?,
    val supportsOtpLockBits: Boolean,
    val authModel: String,
    val recommendedReplacement: String,
    val permanentLockAffectedRegions: List<String>,
    val knownLimitations: List<String>
) {
    val userMemoryPageCount: Int
        get() = if (userStartPage != null && userEndPage != null && userEndPage >= userStartPage) {
            userEndPage - userStartPage + 1
        } else 0
}

object ChipProfileRegistry {

    private val profiles: Map<ChipFamily, ChipProfile> = mapOf(
        ChipFamily.NTAG213 to ChipProfile(
            family = ChipFamily.NTAG213,
            manufacturer = "NXP Semiconductors",
            datasheetReference = "NXP NTAG213/215/216 Product Data Sheet Rev 3.2",
            totalPages = 45,
            pageSizeBytes = 4,
            userStartPage = 4,
            userEndPage = 39,
            staticLockPage = 2,
            dynamicLockPage = 40,
            cfg0Page = 41,
            cfg1Page = 42,
            pwdPage = 43,
            packPage = 44,
            supportsOtpLockBits = true,
            authModel = "32-bit PWD_AUTH (0x1B) + 16-bit PACK + AUTH0/ACCESS (PROT, CFGLCK, AUTHLIM)",
            recommendedReplacement = "NXP NTAG213 (144 B user) or NTAG215 (504 B user)",
            permanentLockAffectedRegions = listOf(
                "Page 2 (Static Lock Bytes L0/L1 — locks Pages 3–15)",
                "Page 3 (Capability Container Byte 3 read/write access nibble -> 0x0F)",
                "Page 40 (Dynamic Lock Bytes D0/D1 — locks Pages 16–39)"
            ),
            knownLimitations = listOf(
                "PWD (Page 43) and PACK (Page 44) are write-only registers with no factory reset backdoor.",
                "Page 40 Byte 2 and upper bits of Bytes 0–1 are RFU (factory values such as 0xBD are NOT locks)."
            )
        ),
        ChipFamily.NTAG215 to ChipProfile(
            family = ChipFamily.NTAG215,
            manufacturer = "NXP Semiconductors",
            datasheetReference = "NXP NTAG213/215/216 Product Data Sheet Rev 3.2",
            totalPages = 135,
            pageSizeBytes = 4,
            userStartPage = 4,
            userEndPage = 129,
            staticLockPage = 2,
            dynamicLockPage = 130,
            cfg0Page = 131,
            cfg1Page = 132,
            pwdPage = 133,
            packPage = 134,
            supportsOtpLockBits = true,
            authModel = "32-bit PWD_AUTH (0x1B) + 16-bit PACK + AUTH0/ACCESS (PROT, CFGLCK, AUTHLIM)",
            recommendedReplacement = "NXP NTAG215 (504 B user) or NTAG216 (888 B user)",
            permanentLockAffectedRegions = listOf(
                "Page 2 (Static Lock Bytes L0/L1 — locks Pages 3–15)",
                "Page 3 (Capability Container Byte 3 -> 0x0F)",
                "Page 130 (Dynamic Lock Bytes D0/D1 — 16-page granularity locks Pages 16–129)"
            ),
            knownLimitations = listOf(
                "PWD (Page 133) and PACK (Page 134) are hardware write-only.",
                "Exceeding AUTHLIM permanently disables PWD_AUTH on protected pages."
            )
        ),
        ChipFamily.NTAG216 to ChipProfile(
            family = ChipFamily.NTAG216,
            manufacturer = "NXP Semiconductors",
            datasheetReference = "NXP NTAG213/215/216 Product Data Sheet Rev 3.2",
            totalPages = 231,
            pageSizeBytes = 4,
            userStartPage = 4,
            userEndPage = 225,
            staticLockPage = 2,
            dynamicLockPage = 226,
            cfg0Page = 227,
            cfg1Page = 228,
            pwdPage = 229,
            packPage = 230,
            supportsOtpLockBits = true,
            authModel = "32-bit PWD_AUTH (0x1B) + 16-bit PACK + AUTH0/ACCESS (PROT, CFGLCK, AUTHLIM)",
            recommendedReplacement = "NXP NTAG216 (888 B user)",
            permanentLockAffectedRegions = listOf(
                "Page 2 (Static Lock Bytes L0/L1 — locks Pages 3–15)",
                "Page 3 (Capability Container Byte 3 -> 0x0F)",
                "Page 226 (Dynamic Lock Bytes D0–D2 — 16-page granularity locks Pages 16–225)"
            ),
            knownLimitations = listOf(
                "PWD (Page 229) and PACK (Page 230) are hardware write-only.",
                "Page 226 D1 bits 6–7 and D2 bit 7 are RFU."
            )
        ),
        ChipFamily.MIFARE_ULTRALIGHT to ChipProfile(
            family = ChipFamily.MIFARE_ULTRALIGHT,
            manufacturer = "NXP Semiconductors",
            datasheetReference = "NXP MF0ICU1 MIFARE Ultralight Data Sheet",
            totalPages = 16,
            pageSizeBytes = 4,
            userStartPage = 4,
            userEndPage = 15,
            staticLockPage = 2,
            dynamicLockPage = null,
            cfg0Page = null,
            cfg1Page = null,
            pwdPage = null,
            packPage = null,
            supportsOtpLockBits = true,
            authModel = "None (OTP Static Lock Bytes on Page 2 only)",
            recommendedReplacement = "NXP NTAG213 (144 B user, modern Type 2)",
            permanentLockAffectedRegions = listOf(
                "Page 2 (Static Lock Bytes L0/L1 — permanently locks Pages 3–15)"
            ),
            knownLimitations = listOf(
                "No password or cryptographic authentication; only irreversible Page 2 static lock bits."
            )
        ),
        ChipFamily.MIFARE_ULTRALIGHT_C to ChipProfile(
            family = ChipFamily.MIFARE_ULTRALIGHT_C,
            manufacturer = "NXP Semiconductors",
            datasheetReference = "NXP MF0ICU2 MIFARE Ultralight C Data Sheet",
            totalPages = 48,
            pageSizeBytes = 4,
            userStartPage = 4,
            userEndPage = 39,
            staticLockPage = 2,
            dynamicLockPage = 40,
            cfg0Page = 42,
            cfg1Page = 43,
            pwdPage = 44,
            packPage = null,
            supportsOtpLockBits = true,
            authModel = "2K3DES Mutual Authentication (0x1A) + AUTH0/AUTH1 (Pages 42–43)",
            recommendedReplacement = "NXP NTAG213 / MIFARE Ultralight AES",
            permanentLockAffectedRegions = listOf(
                "Page 2 (Static Lock Bytes L0/L1 — Pages 3–15)",
                "Page 40 (Dynamic Lock Bytes — Pages 16–39)"
            ),
            knownLimitations = listOf(
                "3DES key pages (44–47) are write-only and cannot be read back."
            )
        ),
        ChipFamily.MIFARE_ULTRALIGHT_EV1 to ChipProfile(
            family = ChipFamily.MIFARE_ULTRALIGHT_EV1,
            manufacturer = "NXP Semiconductors",
            datasheetReference = "NXP MF0ULx1 MIFARE Ultralight EV1 Data Sheet",
            totalPages = 20,
            pageSizeBytes = 4,
            userStartPage = 4,
            userEndPage = 15,
            staticLockPage = 2,
            dynamicLockPage = null,
            cfg0Page = 16,
            cfg1Page = 17,
            pwdPage = 18,
            packPage = 19,
            supportsOtpLockBits = true,
            authModel = "32-bit PWD_AUTH (0x1B) + 16-bit PACK + 3×24-bit one-way counters",
            recommendedReplacement = "NXP NTAG213 or MIFARE Ultralight EV1",
            permanentLockAffectedRegions = listOf(
                "Page 2 (Static Lock Bytes L0/L1 — Pages 3–15)",
                "Page 17 (CFGLCK bit permanently freezes CFG0/CFG1)"
            ),
            knownLimitations = listOf("Only 48 bytes of user memory (Pages 4–15).")
        ),
        ChipFamily.MIFARE_ULTRALIGHT_EV1_128B to ChipProfile(
            family = ChipFamily.MIFARE_ULTRALIGHT_EV1_128B,
            manufacturer = "NXP Semiconductors",
            datasheetReference = "NXP MF0UL21 MIFARE Ultralight EV1 (128B) Data Sheet",
            totalPages = 41,
            pageSizeBytes = 4,
            userStartPage = 4,
            userEndPage = 35,
            staticLockPage = 2,
            dynamicLockPage = 36,
            cfg0Page = 37,
            cfg1Page = 38,
            pwdPage = 39,
            packPage = 40,
            supportsOtpLockBits = true,
            authModel = "32-bit PWD_AUTH (0x1B) + 16-bit PACK + Dynamic Locks (Page 36)",
            recommendedReplacement = "NXP NTAG213 (144 B user) or MIFARE Ultralight EV1 128B",
            permanentLockAffectedRegions = listOf(
                "Page 2 (Static Lock Bytes L0/L1 — Pages 3–15)",
                "Page 36 (Dynamic Lock Bytes — Pages 16–35)"
            ),
            knownLimitations = listOf("PWD (Page 39) and PACK (Page 40) are write-only.")
        ),
        ChipFamily.MIFARE_CLASSIC_1K to ChipProfile(
            family = ChipFamily.MIFARE_CLASSIC_1K,
            manufacturer = "NXP / Compatible",
            datasheetReference = "NXP MF1S50YYX MIFARE Classic EV1 1K",
            totalPages = 64,
            pageSizeBytes = 16,
            userStartPage = 1,
            userEndPage = 62,
            staticLockPage = null,
            dynamicLockPage = null,
            cfg0Page = null,
            cfg1Page = null,
            pwdPage = null,
            packPage = null,
            supportsOtpLockBits = false,
            authModel = "Per-Sector 48-bit Crypto1 Key A / Key B + 3-Byte Access Condition Bits",
            recommendedReplacement = "NXP MIFARE DESFire EV2/EV3 (AES-128 security upgrade) or NTAG215 (for NDEF)",
            permanentLockAffectedRegions = listOf(
                "Sector Trailer Access Condition Bits (irreversible if transport/write bits disabled for both Key A & Key B)"
            ),
            knownLimitations = listOf(
                "Not supported natively by all Android NFC chipsets (Broadcom/some ST controllers omit MifareClassic).",
                "Legacy 48-bit Crypto1 is deprecated for high-security access control."
            )
        ),
        ChipFamily.MIFARE_CLASSIC_4K to ChipProfile(
            family = ChipFamily.MIFARE_CLASSIC_4K,
            manufacturer = "NXP / Compatible",
            datasheetReference = "NXP MF1S70YYX MIFARE Classic EV1 4K",
            totalPages = 256,
            pageSizeBytes = 16,
            userStartPage = 1,
            userEndPage = 254,
            staticLockPage = null,
            dynamicLockPage = null,
            cfg0Page = null,
            cfg1Page = null,
            pwdPage = null,
            packPage = null,
            supportsOtpLockBits = false,
            authModel = "40-Sector 48-bit Crypto1 Key A / Key B + Sector Trailer Access Conditions",
            recommendedReplacement = "NXP MIFARE DESFire EV2/EV3 (4K/8K AES-128)",
            permanentLockAffectedRegions = listOf("Sector Trailer Access Condition Bits across 40 sectors"),
            knownLimitations = listOf("Hardware support varies by Android handset NFC controller.")
        ),
        ChipFamily.MIFARE_DESFIRE_EV1 to ChipProfile(
            family = ChipFamily.MIFARE_DESFIRE_EV1,
            manufacturer = "NXP Semiconductors",
            datasheetReference = "NXP MF3ICD41 MIFARE DESFire EV1",
            totalPages = 0,
            pageSizeBytes = 0,
            userStartPage = null,
            userEndPage = null,
            staticLockPage = null,
            dynamicLockPage = null,
            cfg0Page = null,
            cfg1Page = null,
            pwdPage = null,
            packPage = null,
            supportsOtpLockBits = false,
            authModel = "ISO 14443-4 / ISO 7816-4 AIDs with PICC Master Key & AES-128 / 3DES Application Keys",
            recommendedReplacement = "NXP MIFARE DESFire EV3 (AES-128 / EV2 Secure Messaging)",
            permanentLockAffectedRegions = listOf("PICC Configuration flags & Application Key Settings (when ChangeKey frozen)"),
            knownLimitations = listOf("File directory and private files are cryptographically inaccessible without issuer keys.")
        ),
        ChipFamily.MIFARE_DESFIRE_EV2_EV3 to ChipProfile(
            family = ChipFamily.MIFARE_DESFIRE_EV2_EV3,
            manufacturer = "NXP Semiconductors",
            datasheetReference = "NXP MF3D(H)x2 / MF3D(H)x3 MIFARE DESFire EV2/EV3",
            totalPages = 0,
            pageSizeBytes = 0,
            userStartPage = null,
            userEndPage = null,
            staticLockPage = null,
            dynamicLockPage = null,
            cfg0Page = null,
            cfg1Page = null,
            pwdPage = null,
            packPage = null,
            supportsOtpLockBits = false,
            authModel = "EV2 Secure Messaging (AES-128, CMAC, Proximity Check, Transaction MAC)",
            recommendedReplacement = "NXP MIFARE DESFire EV3 (issuer-provisioned replacement)",
            permanentLockAffectedRegions = listOf("PICC Configuration / Frozen Application Key Settings"),
            knownLimitations = listOf("Requires enterprise issuer HSM/key credentials to modify protected AIDs.")
        ),
        ChipFamily.ISO_15693_SLIX to ChipProfile(
            family = ChipFamily.ISO_15693_SLIX,
            manufacturer = "NXP / ISO 15693 Vendor",
            datasheetReference = "ISO/IEC 15693-3 & NXP ICODE SLIX",
            totalPages = 28,
            pageSizeBytes = 4,
            userStartPage = 0,
            userEndPage = 27,
            staticLockPage = null,
            dynamicLockPage = null,
            cfg0Page = null,
            cfg1Page = null,
            pwdPage = null,
            packPage = null,
            supportsOtpLockBits = true,
            authModel = "ISO 15693 Per-Block LOCK_BLOCK (0x22) OTP Flags & Optional SLIX Password",
            recommendedReplacement = "NXP ICODE SLIX2 (ISO 15693 Type 5, 316 B user)",
            permanentLockAffectedRegions = listOf("Per-block OTP lock flags via ISO 15693 LOCK_BLOCK (0x22)"),
            knownLimitations = listOf("Android NfcV does not expose all vendor privacy/EAS extensions uniformly.")
        )
    )

    fun profileFor(family: ChipFamily): ChipProfile {
        return profiles[family] ?: ChipProfile(
            family = family,
            manufacturer = "Unknown / Standard",
            datasheetReference = "NFC Forum / ISO-IEC Standard",
            totalPages = if (family.pageSizeBytes > 0 && family.totalCapacityBytes != null) {
                family.totalCapacityBytes / family.pageSizeBytes
            } else 0,
            pageSizeBytes = family.pageSizeBytes,
            userStartPage = null,
            userEndPage = null,
            staticLockPage = null,
            dynamicLockPage = null,
            cfg0Page = null,
            cfg1Page = null,
            pwdPage = null,
            packPage = null,
            supportsOtpLockBits = false,
            authModel = "Standard ${family.displayName} access model",
            recommendedReplacement = "NXP NTAG215 (general NDEF) or MIFARE DESFire EV3 (secure access)",
            permanentLockAffectedRegions = listOf("Chip-specific OTP / NDEF read-only lock registers"),
            knownLimitations = listOf("Vendor-specific security registers may not be exposed over generic Android NFC APIs.")
        )
    }
}
