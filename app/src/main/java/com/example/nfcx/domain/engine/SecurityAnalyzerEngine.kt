package com.example.nfcx.domain.engine

import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.ChipIdentification
import com.example.nfcx.domain.model.DiagnosticSeverity
import com.example.nfcx.domain.model.RawTagSnapshot
import com.example.nfcx.domain.model.SecurityAnalysis
import com.example.nfcx.domain.model.SecurityFinding

/**
 * Security Configuration Diagnostics Engine.
 * Inspects documented NTAG21x CFG0/CFG1 & Lock bytes, reports MIFARE Classic
 * hardware/auth requirements without key recovery, and evaluates MIFARE DESFire
 * authorized security metadata.
 */
class SecurityAnalyzerEngine {

    fun analyze(snapshot: RawTagSnapshot, chip: ChipIdentification): SecurityAnalysis {
        return when (chip.chipFamily) {
            ChipFamily.NTAG213 -> analyzeNtag21x(snapshot, dynLockPage = 40, cfg0Page = 41, cfg1Page = 42, totalPages = 45)
            ChipFamily.NTAG215 -> analyzeNtag21x(snapshot, dynLockPage = 130, cfg0Page = 131, cfg1Page = 132, totalPages = 135)
            ChipFamily.NTAG216 -> analyzeNtag21x(snapshot, dynLockPage = 226, cfg0Page = 227, cfg1Page = 228, totalPages = 231)
            ChipFamily.MIFARE_CLASSIC_MINI,
            ChipFamily.MIFARE_CLASSIC_1K,
            ChipFamily.MIFARE_CLASSIC_4K -> analyzeMifareClassic(snapshot, chip)
            ChipFamily.MIFARE_PLUS,
            ChipFamily.MIFARE_DESFIRE_EV1,
            ChipFamily.MIFARE_DESFIRE_EV2_EV3 -> analyzeDesfire(snapshot, chip)
            else -> analyzeGeneric(snapshot, chip)
        }
    }

    private fun analyzeNtag21x(
        snapshot: RawTagSnapshot,
        dynLockPage: Int,
        cfg0Page: Int,
        cfg1Page: Int,
        totalPages: Int
    ): SecurityAnalysis {
        val findings = mutableListOf<SecurityFinding>()
        val unavailable = mutableListOf<String>()

        val page2 = snapshot.readablePages[2]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        val dynLock = snapshot.readablePages[dynLockPage]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        val cfg0 = snapshot.readablePages[cfg0Page]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        val cfg1 = snapshot.readablePages[cfg1Page]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }

        val staticLockHex = if (page2 != null && page2.size == 4) {
            HexUtils.bytesToHex(byteArrayOf(page2[2], page2[3]))
        } else {
            unavailable += "Static Lock Bytes (Page 2 unreadable)"
            null
        }
        val staticLocked = page2 != null && page2.size == 4 && (page2[2].toInt() != 0 || page2[3].toInt() != 0)

        val dynLockHex = if (dynLock != null && dynLock.size == 4) {
            HexUtils.bytesToHex(byteArrayOf(dynLock[0], dynLock[1], dynLock[2]))
        } else {
            unavailable += "Dynamic Lock Bytes (Page $dynLockPage unreadable — may be behind AUTH0)"
            null
        }
        val dynLocked = dynLock != null && dynLock.size == 4 &&
            (dynLock[0].toInt() != 0 || dynLock[1].toInt() != 0 || dynLock[2].toInt() != 0)

        val auth0 = cfg0?.getOrNull(3)?.toInt()?.and(0xFF)
        val accessByte = cfg1?.getOrNull(0)?.toInt()?.and(0xFF)

        val pwdConfigured = auth0?.let { it < totalPages }
        val protBit = accessByte?.let { (it and 0x80) != 0 }
        val cfgLckBit = accessByte?.let { (it and 0x40) != 0 }
        val authLim = accessByte?.let { it and 0x07 }

        if (cfg0 == null) unavailable += "CFG0 / AUTH0 register (Page $cfg0Page unreadable)"
        if (cfg1 == null) unavailable += "CFG1 / ACCESS register (Page $cfg1Page unreadable)"
        unavailable += "PWD (32-bit) and PACK (16-bit) registers are hardware write-only and cannot be read back."

        if (staticLocked || dynLocked) {
            findings += SecurityFinding(
                id = "NTAG_LOCK_ACTIVE",
                title = "Irreversible Lock Bits Active",
                severity = DiagnosticSeverity.WARNING,
                detail = "Static lock ($staticLockHex) or dynamic lock ($dynLockHex) bits are set to 1. Hardware lock bits on NTAG21x are one-time programmable (OTP) and cannot be cleared."
            )
        } else if (staticLockHex != null) {
            findings += SecurityFinding(
                id = "NTAG_LOCK_CLEAR",
                title = "Static Lock Bits Clear",
                severity = DiagnosticSeverity.PASS,
                detail = "Page 2 static lock bytes are 00 00; user pages 4..15 are not permanently hardware-locked."
            )
        }

        if (pwdConfigured == true) {
            findings += SecurityFinding(
                id = "NTAG_PWD_ACTIVE",
                title = "32-Bit Password Protection Enabled (AUTH0 = Page $auth0)",
                severity = DiagnosticSeverity.INFO,
                detail = if (protBit == true) {
                    "PROT=1: Both READ and WRITE operations from Page $auth0 upward require PWD_AUTH (0x1B)."
                } else {
                    "PROT=0: WRITE operations from Page $auth0 upward require PWD_AUTH (0x1B); READ remains open."
                }
            )
        } else if (pwdConfigured == false) {
            findings += SecurityFinding(
                id = "NTAG_PWD_DISABLED",
                title = "No Password Protection Configured (AUTH0 = 0xFF)",
                severity = DiagnosticSeverity.PASS,
                detail = "User memory is not gated by PWD_AUTH. Authorized owners can configure password protection in Tag Explorer."
            )
        }

        if (cfgLckBit == true) {
            findings += SecurityFinding(
                id = "NTAG_CFGLCK_SET",
                title = "Configuration Pages Permanently Locked (CFGLCK=1)",
                severity = DiagnosticSeverity.WARNING,
                detail = "Configuration pages (AUTH0 / ACCESS) are permanently locked against future changes."
            )
        }

        if (authLim != null && authLim > 0) {
            findings += SecurityFinding(
                id = "NTAG_AUTHLIM",
                title = "Failed Authentication Attempt Limit Active (AUTHLIM=$authLim)",
                severity = DiagnosticSeverity.WARNING,
                detail = "Exceeding $authLim consecutive failed PWD_AUTH attempts permanently blocks password-protected access on hardware."
            )
        }

        val permanentLock = staticLocked || dynLocked || (cfgLckBit == true) || snapshot.ndefIsWritable == false
        val overallStatus = when {
            permanentLock && pwdConfigured == true -> "Password-Protected & Partially Locked"
            permanentLock -> "Hardware Lock Bits Set (Read-Only / OTP)"
            pwdConfigured == true -> "Password-Protected (NTAG PWD_AUTH)"
            cfg0 == null && snapshot.unreadablePages.isNotEmpty() -> "Protected / Configuration Unreadable"
            else -> "Open Configuration (No Hardware Protection)"
        }

        val protectionLevel = when {
            permanentLock -> "Irreversible Lock Active"
            pwdConfigured == true && protBit == true -> "Read + Write Password Protected"
            pwdConfigured == true -> "Write Password Protected"
            cfg0 == null -> "Indeterminate (Protected Pages)"
            else -> "Unprotected / Standard NDEF"
        }

        return SecurityAnalysis(
            overallStatus = overallStatus,
            protectionLevel = protectionLevel,
            authRequired = pwdConfigured ?: (snapshot.unreadablePages.isNotEmpty()),
            passwordProtectionConfigured = pwdConfigured,
            auth0Page = auth0,
            accessByteHex = accessByte?.let { "0x${it.toString(16).uppercase().padStart(2, '0')}" },
            readProtectionEnabled = protBit,
            writeProtectionEnabled = pwdConfigured ?: permanentLock,
            configLocked = cfgLckBit,
            authLimitAttempts = authLim,
            staticLockBytesHex = staticLockHex,
            dynamicLockBytesHex = dynLockHex,
            permanentLockDetected = permanentLock,
            configurableLockDetected = !permanentLock,
            cryptoCapabilities = listOf(
                "32-bit PWD_AUTH with 16-bit PACK verification",
                "NXP ECC Originality Signature (READ_SIG 0x3C)",
                "One-Time Programmable Static & Dynamic Lock Bits"
            ),
            keyManagementRequirements = "Requires owner-managed 32-bit PWD (4 bytes) and 16-bit PACK (2 bytes). Never stored in scan history.",
            unavailableMetadata = unavailable,
            findings = findings
        )
    }

    private fun analyzeMifareClassic(snapshot: RawTagSnapshot, chip: ChipIdentification): SecurityAnalysis {
        val hwSupported = snapshot.techList.contains(com.example.nfcx.domain.model.NfcTechnology.MIFARE_CLASSIC)
        val findings = mutableListOf(
            SecurityFinding(
                id = "MFC_AUTH_REQUIRED",
                title = "Sector-Level Key A / Key B Authentication Required",
                severity = DiagnosticSeverity.INFO,
                detail = "Each MIFARE Classic sector (${snapshot.mifareClassicSectorCount ?: 16} sectors) enforces independent Key A, Key B, and 3-byte Access Condition matrices stored in the sector trailer."
            ),
            SecurityFinding(
                id = "MFC_HARDWARE_SUPPORT",
                title = if (hwSupported) "Android NFC Controller Supports MIFARE Classic" else "MIFARE Classic Hardware Support Unavailable",
                severity = if (hwSupported) DiagnosticSeverity.PASS else DiagnosticSeverity.WARNING,
                detail = if (hwSupported) {
                    "Device NFC controller exposes android.nfc.tech.MifareClassic. Authorized sector access requires legitimate issuer credentials."
                } else {
                    "This Android NFC chipset does not expose native MIFARE Classic authentication APIs; only ISO 14443-3A anti-collision parameters (UID/ATQA/SAK) are observable."
                }
            ),
            SecurityFinding(
                id = "MFC_CRYPTO_NOTE",
                title = "Legacy Proprietary Crypto1 Architecture",
                severity = DiagnosticSeverity.WARNING,
                detail = "MIFARE Classic uses legacy 48-bit Crypto1 stream encryption. For modern access control, organizations should migrate to AES-based ISO-DEP cards (e.g., DESFire EV2/EV3). NFC-X Advanced does not perform unauthorized key extraction."
            )
        )

        return SecurityAnalysis(
            overallStatus = "Credential-Gated Sector Authentication",
            protectionLevel = "Per-Sector Key A / Key B (48-bit Crypto1)",
            authRequired = true,
            passwordProtectionConfigured = true,
            auth0Page = null,
            accessByteHex = null,
            readProtectionEnabled = true,
            writeProtectionEnabled = true,
            configLocked = null,
            authLimitAttempts = null,
            staticLockBytesHex = null,
            dynamicLockBytesHex = null,
            permanentLockDetected = false,
            configurableLockDetected = false,
            cryptoCapabilities = listOf(
                "48-bit proprietary Crypto1 mutual authentication per sector",
                "3-byte Sector Trailer Access Conditions (C1/C2/C3 bits)"
            ),
            keyManagementRequirements = "Issuer-managed 6-byte Key A and Key B per sector. Unauthorized key recovery is strictly disabled.",
            unavailableMetadata = listOf(
                "Sector trailer access bits (inaccessible without authorized sector keys)",
                "Sector data blocks (not read without authorized credentials)",
                "Key A / Key B values (never readable on hardware)"
            ),
            findings = findings
        )
    }

    private fun analyzeDesfire(snapshot: RawTagSnapshot, chip: ChipIdentification): SecurityAnalysis {
        val findings = mutableListOf(
            SecurityFinding(
                id = "DESFIRE_ISO_DEP",
                title = "ISO 14443-4 Smart Card Security Architecture",
                severity = DiagnosticSeverity.PASS,
                detail = "${chip.chipDisplayName} uses structured AIDs (Application Identifiers), file-level communication modes (Plain, MACed, Full Enciphered), and hardware cryptographic engines."
            ),
            SecurityFinding(
                id = "DESFIRE_CREDENTIAL_BOUNDARY",
                title = "Authorized Credentials Required for Application Inspection",
                severity = DiagnosticSeverity.INFO,
                detail = "Master Key (PICC) and Application Keys are strictly protected in secure silicon. Only publicly selectable applications (such as NDEF AID D2760000850101) are inspected in read-only mode."
            )
        )

        return SecurityAnalysis(
            overallStatus = "Hardware Cryptographic Smart Card",
            protectionLevel = "Mutual Auth (AES-128 / 3DES / EV2 Secure Messaging)",
            authRequired = true,
            passwordProtectionConfigured = true,
            auth0Page = null,
            accessByteHex = null,
            readProtectionEnabled = snapshot.ndefAppSelectable != true,
            writeProtectionEnabled = true,
            configLocked = null,
            authLimitAttempts = null,
            staticLockBytesHex = null,
            dynamicLockBytesHex = null,
            permanentLockDetected = false,
            configurableLockDetected = false,
            cryptoCapabilities = listOf(
                "AES-128 / 2K3DES / 3K3DES Mutual Authentication",
                "CMAC Message Authentication & Session Key Derivation",
                "EV2 Proximity Check & Transaction MAC (on EV2/EV3 silicon)"
            ),
            keyManagementRequirements = "Enterprise HSM / Issuer-managed PICC Master Key and per-AID Application Keys.",
            unavailableMetadata = listOf(
                "Private AID directory (if PICC Master Key restricts free listing)",
                "Encrypted application files and key version tables without authorized session"
            ),
            findings = findings
        )
    }

    private fun analyzeGeneric(snapshot: RawTagSnapshot, chip: ChipIdentification): SecurityAnalysis {
        val readOnly = snapshot.ndefIsWritable == false
        val findings = mutableListOf(
            SecurityFinding(
                id = "GENERIC_SECURITY_STATUS",
                title = if (readOnly) "Tag Reports Read-Only Status" else "Limited Security Metadata Available",
                severity = if (readOnly) DiagnosticSeverity.WARNING else DiagnosticSeverity.INFO,
                detail = "Technology profile (${chip.forumType.label}) exposes ${if (readOnly) "read-only NDEF status" else "standard public discovery metadata"}. Proprietary security registers cannot be inspected without vendor-documented commands."
            )
        )

        return SecurityAnalysis(
            overallStatus = if (readOnly) "Read-Only / Write Restricted" else "Standard / Security Status Unverified",
            protectionLevel = if (readOnly) "Write-Locked" else "Unknown / Open Public Interface",
            authRequired = if (snapshot.unreadablePages.isNotEmpty()) true else null,
            passwordProtectionConfigured = null,
            auth0Page = null,
            accessByteHex = null,
            readProtectionEnabled = if (snapshot.unreadablePages.isNotEmpty()) true else null,
            writeProtectionEnabled = readOnly,
            configLocked = null,
            authLimitAttempts = null,
            staticLockBytesHex = null,
            dynamicLockBytesHex = null,
            permanentLockDetected = readOnly && snapshot.ndefCanMakeReadOnly == false,
            configurableLockDetected = snapshot.ndefCanMakeReadOnly == true,
            cryptoCapabilities = listOf("Standard ${chip.forumType.label} access controls"),
            keyManagementRequirements = "Refer to chip manufacturer datasheet for any proprietary password or cryptographic lock commands.",
            unavailableMetadata = listOf(
                "Vendor-specific security registers not exposed via generic Android NFC APIs"
            ),
            findings = findings
        )
    }
}
