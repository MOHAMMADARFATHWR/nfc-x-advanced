package com.example.nfcx.domain.engine

import com.example.nfcx.domain.detection.ChipProfileRegistry
import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.ChipIdentification
import com.example.nfcx.domain.model.ConfigLockState
import com.example.nfcx.domain.model.DiagnosticSeverity
import com.example.nfcx.domain.model.NdefWriteCapabilityState
import com.example.nfcx.domain.model.NfcTechnology
import com.example.nfcx.domain.model.OtpMemoryLockState
import com.example.nfcx.domain.model.RawTagSnapshot
import com.example.nfcx.domain.model.SecurityAnalysis
import com.example.nfcx.domain.model.SecurityFinding
import com.example.nfcx.domain.security.LockBitDecoder

/**
 * Evidence-Based Security Configuration Analyzer.
 *
 * Enforces two critical accuracy guarantees:
 *  1. Uses [LockBitDecoder] + [ChipProfileRegistry] to decode exact OTP lock bits,
 *     block-lock controls (BL_*), and RFU/factory bytes per datasheet rather than treating any non-zero byte as a lock.
 *  2. Strictly separates NDEF read-only reporting (`ndefIsWritable == false`) from proven
 *     permanent OTP hardware locking and configuration locking (`CFGLCK=1`).
 */
class SecurityAnalyzerEngine {

    fun analyze(snapshot: RawTagSnapshot, chip: ChipIdentification): SecurityAnalysis {
        return when (chip.chipFamily) {
            ChipFamily.NTAG213,
            ChipFamily.NTAG215,
            ChipFamily.NTAG216,
            ChipFamily.MIFARE_ULTRALIGHT,
            ChipFamily.MIFARE_ULTRALIGHT_C,
            ChipFamily.MIFARE_ULTRALIGHT_EV1,
            ChipFamily.MIFARE_ULTRALIGHT_EV1_128B -> analyzeType2Chip(snapshot, chip)
            ChipFamily.MIFARE_CLASSIC_MINI,
            ChipFamily.MIFARE_CLASSIC_1K,
            ChipFamily.MIFARE_CLASSIC_4K -> analyzeMifareClassic(snapshot, chip)
            ChipFamily.MIFARE_PLUS,
            ChipFamily.MIFARE_DESFIRE_EV1,
            ChipFamily.MIFARE_DESFIRE_EV2_EV3 -> analyzeDesfire(snapshot, chip)
            else -> analyzeGeneric(snapshot, chip)
        }
    }

    private fun resolveNdefWriteState(snapshot: RawTagSnapshot): NdefWriteCapabilityState {
        return when {
            snapshot.ndefIsWritable == true -> NdefWriteCapabilityState.WRITABLE
            snapshot.ndefIsWritable == false -> NdefWriteCapabilityState.NDEF_READ_ONLY
            !snapshot.techList.contains(NfcTechnology.NDEF) &&
                !snapshot.techList.contains(NfcTechnology.NDEF_FORMATABLE) ->
                NdefWriteCapabilityState.UNSUPPORTED_OR_NOT_NDEF
            else -> NdefWriteCapabilityState.UNKNOWN
        }
    }

    private fun analyzeType2Chip(snapshot: RawTagSnapshot, chip: ChipIdentification): SecurityAnalysis {
        val profile = ChipProfileRegistry.profileFor(chip.chipFamily)
        val isNtag21x = chip.chipFamily in setOf(ChipFamily.NTAG213, ChipFamily.NTAG215, ChipFamily.NTAG216)
        val findings = mutableListOf<SecurityFinding>()
        val unavailable = mutableListOf<String>()

        val page2 = profile.staticLockPage?.let { p ->
            snapshot.readablePages[p]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        }
        val dynLock = profile.dynamicLockPage?.let { p ->
            snapshot.readablePages[p]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        }
        val cfg0 = profile.cfg0Page?.let { p ->
            snapshot.readablePages[p]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        }
        val cfg1 = profile.cfg1Page?.let { p ->
            snapshot.readablePages[p]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        }

        val decodedLocks = LockBitDecoder.decodeType2Locks(
            family = chip.chipFamily,
            page2Bytes = page2,
            dynamicLockBytes = dynLock
        )

        if (!decodedLocks.staticLockInspected && profile.staticLockPage != null) {
            unavailable += "Static Lock Bytes (Page ${profile.staticLockPage} unreadable)"
        }
        if (!decodedLocks.dynamicLockInspected && profile.dynamicLockPage != null) {
            unavailable += "Dynamic Lock Bytes (Page ${profile.dynamicLockPage} unreadable — may be behind AUTH0)"
        }

        val auth0 = if (isNtag21x || chip.chipFamily == ChipFamily.MIFARE_ULTRALIGHT_EV1 || chip.chipFamily == ChipFamily.MIFARE_ULTRALIGHT_EV1_128B) {
            cfg0?.getOrNull(3)?.toInt()?.and(0xFF)
        } else null

        val accessByte = if (isNtag21x || chip.chipFamily == ChipFamily.MIFARE_ULTRALIGHT_EV1 || chip.chipFamily == ChipFamily.MIFARE_ULTRALIGHT_EV1_128B) {
            cfg1?.getOrNull(0)?.toInt()?.and(0xFF)
        } else null

        val pwdConfigured = auth0?.let { it < profile.totalPages }
        val protBit = accessByte?.let { (it and 0x80) != 0 }
        val cfgLckBit = accessByte?.let { (it and 0x40) != 0 }
        val authLim = accessByte?.let { it and 0x07 }

        if (profile.cfg0Page != null && cfg0 == null) {
            unavailable += "CFG0 / AUTH0 register (Page ${profile.cfg0Page} unreadable)"
        }
        if (profile.cfg1Page != null && cfg1 == null) {
            unavailable += "CFG1 / ACCESS register (Page ${profile.cfg1Page} unreadable)"
        }
        if (profile.pwdPage != null) {
            unavailable += "PWD/Key registers (Page ${profile.pwdPage}${profile.packPage?.let { "/$it" } ?: ""}) are hardware write-only and cannot be read back."
        }

        val ndefWriteState = resolveNdefWriteState(snapshot)

        val otpMemoryLockState = when {
            !decodedLocks.staticLockInspected && !decodedLocks.dynamicLockInspected ->
                OtpMemoryLockState.UNKNOWN
            decodedLocks.totalUserPagesCount > 0 && decodedLocks.lockedUserPagesCount >= decodedLocks.totalUserPagesCount ->
                OtpMemoryLockState.FULL_OTP_LOCK
            decodedLocks.hasAnyVerifiedOtpLock ->
                OtpMemoryLockState.PARTIAL_OTP_LOCK
            profile.dynamicLockPage != null && !decodedLocks.dynamicLockInspected ->
                OtpMemoryLockState.UNKNOWN
            else ->
                OtpMemoryLockState.NONE
        }

        val configLockState = when {
            profile.cfg1Page == null -> ConfigLockState.NOT_APPLICABLE
            cfgLckBit == true -> ConfigLockState.PERMANENTLY_LOCKED
            cfgLckBit == false -> ConfigLockState.UNLOCKED
            snapshot.unreadablePages.contains(profile.cfg1Page) -> ConfigLockState.PROTECTED_UNREADABLE
            else -> ConfigLockState.UNKNOWN
        }

        // Permanent hardware lock is ONLY true when verified OTP memory locks or CFGLCK=1 are proven in silicon!
        val verifiedPermanentLock = decodedLocks.hasAnyVerifiedOtpLock || cfgLckBit == true

        // 1. Report exact decoded OTP page lock ranges
        when (otpMemoryLockState) {
            OtpMemoryLockState.FULL_OTP_LOCK,
            OtpMemoryLockState.PARTIAL_OTP_LOCK -> {
                val rangeSummary = buildList {
                    if (decodedLocks.ccLocked) add("Page 3 (CC)")
                    decodedLocks.lockedRanges.forEach { add(it.rangeLabel()) }
                }.joinToString(", ")
                findings += SecurityFinding(
                    id = "TYPE2_OTP_LOCK_ACTIVE",
                    title = "${otpMemoryLockState.label} (${decodedLocks.lockedUserPagesCount}/${decodedLocks.totalUserPagesCount} User Pages)",
                    severity = DiagnosticSeverity.WARNING,
                    detail = "Verified OTP lock bits are programmed for: $rangeSummary. One-time programmable lock fuses cannot be cleared in software."
                )
            }
            OtpMemoryLockState.NONE -> {
                findings += SecurityFinding(
                    id = "TYPE2_OTP_LOCK_CLEAR",
                    title = "Static & Dynamic OTP Lock Bits Clear",
                    severity = DiagnosticSeverity.PASS,
                    detail = "Decoded lock bytes confirm zero user memory pages are permanently OTP-locked."
                )
            }
            OtpMemoryLockState.UNKNOWN -> {
                findings += SecurityFinding(
                    id = "TYPE2_OTP_LOCK_UNVERIFIED",
                    title = "OTP Lock Status Partially Unverified",
                    severity = DiagnosticSeverity.INFO,
                    detail = "Not all static/dynamic lock pages could be read (e.g., dynamic lock page may sit behind AUTH0). Do not assume pages are unlocked or permanently locked without verifying all lock bytes."
                )
            }
            OtpMemoryLockState.NOT_APPLICABLE -> Unit
        }

        // 2. Separate Block-Lock control bits (BL_*) from user memory locks
        if (decodedLocks.blockLockControls.isNotEmpty()) {
            findings += SecurityFinding(
                id = "TYPE2_BLOCK_LOCK_CONTROLS",
                title = "Block-Locking Control Bits Set (${decodedLocks.blockLockControls.size})",
                severity = DiagnosticSeverity.INFO,
                detail = "Block-lock bits freeze future changes to lock bits themselves without locking user pages: ${decodedLocks.blockLockControls.joinToString("; ")}."
            )
        }

        // 3. Explain ignored RFU/factory bytes so users see why non-zero RFU bytes aren't false positives
        if (decodedLocks.reservedBitsNotes.isNotEmpty()) {
            findings += SecurityFinding(
                id = "TYPE2_RFU_IGNORED",
                title = "Non-Zero RFU / Factory Bytes Excluded From Lock Calculation",
                severity = DiagnosticSeverity.PASS,
                detail = decodedLocks.reservedBitsNotes.joinToString(" ")
            )
        }

        // 4. Separate NDEF Read-Only from Proven OTP Hardware Lock
        if (ndefWriteState == NdefWriteCapabilityState.NDEF_READ_ONLY && !verifiedPermanentLock) {
            findings += SecurityFinding(
                id = "NDEF_READ_ONLY_SEPARATE",
                title = "NDEF Reports Read-Only (OTP Hardware Lock Not Proven)",
                severity = DiagnosticSeverity.WARNING,
                detail = "Android Ndef.isWritable reported false, but inspected OTP lock bits do not prove permanent page locking. This can occur from Capability Container byte 3 (0x0F), password write protection (AUTH0), or controller restrictions."
            )
        }

        // 5. Password / AUTH0 / CFGLCK / AUTHLIM findings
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
                detail = "CFG0/CFG1 configuration registers (AUTH0 / ACCESS) are permanently frozen against future updates."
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

        val overallStatus = when {
            verifiedPermanentLock && pwdConfigured == true -> "Password-Protected & OTP Locked"
            otpMemoryLockState == OtpMemoryLockState.FULL_OTP_LOCK -> "Full User Memory OTP Locked"
            verifiedPermanentLock -> "Partial OTP / Config Lock Active"
            pwdConfigured == true -> "Password-Protected (NTAG PWD_AUTH)"
            ndefWriteState == NdefWriteCapabilityState.NDEF_READ_ONLY -> "NDEF Read-Only (OTP Unverified)"
            cfg0 == null && snapshot.unreadablePages.isNotEmpty() -> "Protected / Configuration Unreadable"
            else -> "Open Configuration (No Active Hardware Lock)"
        }

        val protectionLevel = when {
            otpMemoryLockState == OtpMemoryLockState.FULL_OTP_LOCK -> "Permanent Full OTP Lock"
            verifiedPermanentLock -> "Permanent Partial OTP / Config Lock"
            pwdConfigured == true && protBit == true -> "Read + Write Password Protected"
            pwdConfigured == true -> "Write Password Protected"
            ndefWriteState == NdefWriteCapabilityState.NDEF_READ_ONLY -> "NDEF Read-Only (Non-OTP / Unverified)"
            cfg0 == null && profile.cfg0Page != null -> "Indeterminate (Config Unreadable)"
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
            writeProtectionEnabled = pwdConfigured ?: (verifiedPermanentLock || ndefWriteState == NdefWriteCapabilityState.NDEF_READ_ONLY),
            configLocked = cfgLckBit,
            authLimitAttempts = authLim,
            staticLockBytesHex = decodedLocks.rawStaticLockHex,
            dynamicLockBytesHex = decodedLocks.rawDynamicLockHex,
            permanentLockDetected = verifiedPermanentLock,
            configurableLockDetected = !verifiedPermanentLock && configLockState != ConfigLockState.PERMANENTLY_LOCKED,
            cryptoCapabilities = listOf(
                profile.authModel,
                "Datasheet Reference: ${profile.datasheetReference}"
            ),
            keyManagementRequirements = if (profile.pwdPage != null) {
                "Requires owner-managed credentials (${profile.authModel}). Credentials are never stored in scan history."
            } else {
                "No cryptographic authentication on ${chip.chipDisplayName}; relies on static lock bits."
            },
            unavailableMetadata = unavailable,
            findings = findings,
            ndefWriteState = ndefWriteState,
            otpMemoryLockState = otpMemoryLockState,
            configLockState = configLockState,
            decodedLockState = decodedLocks
        )
    }

    private fun analyzeMifareClassic(snapshot: RawTagSnapshot, chip: ChipIdentification): SecurityAnalysis {
        val hwSupported = snapshot.techList.contains(NfcTechnology.MIFARE_CLASSIC)
        val ndefState = resolveNdefWriteState(snapshot)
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
            findings = findings,
            ndefWriteState = ndefState,
            otpMemoryLockState = OtpMemoryLockState.NOT_APPLICABLE,
            configLockState = ConfigLockState.PROTECTED_UNREADABLE,
            decodedLockState = null
        )
    }

    private fun analyzeDesfire(snapshot: RawTagSnapshot, chip: ChipIdentification): SecurityAnalysis {
        val ndefState = resolveNdefWriteState(snapshot)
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
            findings = findings,
            ndefWriteState = ndefState,
            otpMemoryLockState = OtpMemoryLockState.NOT_APPLICABLE,
            configLockState = ConfigLockState.PROTECTED_UNREADABLE,
            decodedLockState = null
        )
    }

    private fun analyzeGeneric(snapshot: RawTagSnapshot, chip: ChipIdentification): SecurityAnalysis {
        val ndefState = resolveNdefWriteState(snapshot)
        val readOnly = ndefState == NdefWriteCapabilityState.NDEF_READ_ONLY
        val findings = mutableListOf(
            SecurityFinding(
                id = "GENERIC_SECURITY_STATUS",
                title = if (readOnly) "NDEF Reports Read-Only (OTP Lock Unverified)" else "Limited Security Metadata Available",
                severity = if (readOnly) DiagnosticSeverity.WARNING else DiagnosticSeverity.INFO,
                detail = "Technology profile (${chip.forumType.label}) exposes ${if (readOnly) "read-only NDEF status, which does not by itself prove OTP hardware lock bits are blown" else "standard public discovery metadata"}. Proprietary security registers cannot be inspected without vendor-documented commands."
            )
        )

        return SecurityAnalysis(
            overallStatus = if (readOnly) "NDEF Read-Only (Hardware Lock Unverified)" else "Standard / Security Status Unverified",
            protectionLevel = if (readOnly) "NDEF Read-Only" else "Unknown / Open Public Interface",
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
            permanentLockDetected = false, // Never claim proven permanent OTP lock without reading lock bits!
            configurableLockDetected = snapshot.ndefCanMakeReadOnly == true,
            cryptoCapabilities = listOf("Standard ${chip.forumType.label} access controls"),
            keyManagementRequirements = "Refer to chip manufacturer datasheet for any proprietary password or cryptographic lock commands.",
            unavailableMetadata = listOf(
                "Vendor-specific OTP lock and security registers not exposed via generic Android NFC APIs"
            ),
            findings = findings,
            ndefWriteState = ndefState,
            otpMemoryLockState = OtpMemoryLockState.UNKNOWN,
            configLockState = ConfigLockState.UNKNOWN,
            decodedLockState = null
        )
    }
}
