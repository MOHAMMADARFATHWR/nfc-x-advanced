package com.example.nfcx.domain.engine

import com.example.nfcx.domain.detection.ChipProfileRegistry
import com.example.nfcx.domain.model.CapabilityVerdict
import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.ChipIdentification
import com.example.nfcx.domain.model.ConfigLockState
import com.example.nfcx.domain.model.MemoryLayout
import com.example.nfcx.domain.model.MemorySectionType
import com.example.nfcx.domain.model.NdefWriteCapabilityState
import com.example.nfcx.domain.model.OtpMemoryLockState
import com.example.nfcx.domain.model.RecoveryCapabilityItem
import com.example.nfcx.domain.model.RecoveryCategory
import com.example.nfcx.domain.model.RecoveryPlan
import com.example.nfcx.domain.model.SecurityAnalysis

/**
 * Read-Only Recovery Intelligence Engine.
 * Evaluates verified OTP lock bits, config locks, NDEF write status, and authentication posture
 * to answer: What restrictions are permanent? Can owner credentials modify config? Should data be migrated?
 */
class AuthorizedRecoveryEngine {

    private val ethicalNotice =
        "NFC-X Advanced strictly follows ethical cybersecurity boundaries: no password brute-forcing, key extraction, cryptographic bypasses, replay attacks, or access-card cloning."

    fun buildRecoveryPlan(
        chip: ChipIdentification,
        memory: MemoryLayout,
        security: SecurityAnalysis
    ): RecoveryPlan {
        val profile = ChipProfileRegistry.profileFor(chip.chipFamily)
        val isNtag21x = chip.chipFamily in setOf(ChipFamily.NTAG213, ChipFamily.NTAG215, ChipFamily.NTAG216)
        val isEncryptedCard = chip.chipFamily in setOf(
            ChipFamily.MIFARE_CLASSIC_MINI,
            ChipFamily.MIFARE_CLASSIC_1K,
            ChipFamily.MIFARE_CLASSIC_4K,
            ChipFamily.MIFARE_PLUS,
            ChipFamily.MIFARE_DESFIRE_EV1,
            ChipFamily.MIFARE_DESFIRE_EV2_EV3
        )

        val readableUserBytes = memory.pages
            .filter { it.sectionType == MemorySectionType.USER_MEMORY && it.hexBytes != null }
            .sumOf { page -> runCatching { HexUtils.hexToBytes(page.hexBytes!!).size }.getOrDefault(0) }
            .let { if (it > 0) it else memory.accessibleBytes }

        val fullOtpLocked = security.otpMemoryLockState == OtpMemoryLockState.FULL_OTP_LOCK
        val anyOtpLocked = security.otpMemoryLockState == OtpMemoryLockState.PARTIAL_OTP_LOCK || fullOtpLocked
        val cfgPermanentlyLocked = security.configLockState == ConfigLockState.PERMANENTLY_LOCKED

        val category = when {
            fullOtpLocked || (anyOtpLocked && cfgPermanentlyLocked) || security.permanentLockDetected ->
                RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION
            isEncryptedCard ->
                RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS
            isNtag21x && security.passwordProtectionConfigured == true ->
                RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS
            isNtag21x && security.passwordProtectionConfigured == false &&
                security.otpMemoryLockState == OtpMemoryLockState.NONE &&
                security.ndefWriteState != NdefWriteCapabilityState.NDEF_READ_ONLY ->
                RecoveryCategory.RECOVERABLE_CONFIGURATION
            security.ndefWriteState == NdefWriteCapabilityState.NDEF_READ_ONLY && !security.permanentLockDetected ->
                RecoveryCategory.UNKNOWN_SECURITY_STATUS
            security.authRequired == null && security.passwordProtectionConfigured == null ->
                RecoveryCategory.UNKNOWN_SECURITY_STATUS
            else ->
                RecoveryCategory.UNSUPPORTED_RECOVERY
        }

        val canModifyWithCredentials: Boolean? = when {
            fullOtpLocked -> false
            cfgPermanentlyLocked && anyOtpLocked -> false
            isEncryptedCard -> true // With authorized issuer/HSM keys
            isNtag21x && security.passwordProtectionConfigured == true && !cfgPermanentlyLocked -> true
            category == RecoveryCategory.RECOVERABLE_CONFIGURATION -> true
            security.otpMemoryLockState == OtpMemoryLockState.UNKNOWN || security.configLockState == ConfigLockState.PROTECTED_UNREADABLE -> null
            else -> false
        }

        val capabilityMatrix = buildCapabilityMatrix(
            chip = chip,
            memory = memory,
            security = security,
            isNtag21x = isNtag21x,
            isEncryptedCard = isEncryptedCard,
            readableUserBytes = readableUserBytes,
            recommendedReplacement = profile.recommendedReplacement
        )

        val headline = when (category) {
            RecoveryCategory.RECOVERABLE_CONFIGURATION ->
                "Tag Configuration Is Open & Reprogrammable"
            RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS ->
                "Authorized Credentials Required for Modification"
            RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION ->
                if (fullOtpLocked) "All User Memory OTP-Locked (Permanent)" else "Verified OTP / Config Lock Bits Are Permanently Set"
            RecoveryCategory.UNSUPPORTED_RECOVERY ->
                "Manufacturer-Supported Recovery Not Available"
            RecoveryCategory.UNKNOWN_SECURITY_STATUS ->
                if (security.ndefWriteState == NdefWriteCapabilityState.NDEF_READ_ONLY) {
                    "NDEF Reports Read-Only (OTP Lock Unverified)"
                } else {
                    "Security Registers Incomplete or Unverified"
                }
        }

        val summary = when (category) {
            RecoveryCategory.RECOVERABLE_CONFIGURATION ->
                "Detected ${chip.chipDisplayName} with verified clear static/dynamic OTP lock bits and no active password gate. As the tag owner, you can reformat NDEF, overwrite user memory, or configure new access controls directly."
            RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS ->
                "Detected ${chip.chipDisplayName} with active authentication protection and no full OTP memory freeze. Modification or credential rotation requires the legitimate owner password or issuer key."
            RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION -> {
                val decoded = security.decodedLockState
                val lockRatio = if (decoded != null && decoded.totalUserPagesCount > 0) {
                    "${decoded.lockedUserPagesCount}/${decoded.totalUserPagesCount} user pages"
                } else "one or more OTP registers"
                "Verified hardware lock fuses on ${chip.chipDisplayName} ($lockRatio) are permanently blown. Locked pages cannot be reversed in software; keep as read-only or migrate readable data ($readableUserBytes B) to a fresh tag."
            }
            RecoveryCategory.UNSUPPORTED_RECOVERY ->
                "This transponder family (${chip.chipDisplayName}) does not expose a documented Android reset mechanism for its current protection state."
            RecoveryCategory.UNKNOWN_SECURITY_STATUS ->
                if (security.ndefWriteState == NdefWriteCapabilityState.NDEF_READ_ONLY) {
                    "Android reports NDEF read-only, but inspected OTP lock registers did not prove permanent hardware locks. Verify Capability Container (Page 3) or AUTH0 password gates before assuming the tag is permanently bricked."
                } else {
                    "Key security configuration pages could not be verified. Confirm physical alignment over the NFC antenna before taking recovery action."
                }
        }

        val migrationRecommendation = when {
            fullOtpLocked || (anyOtpLocked && cfgPermanentlyLocked) ->
                "Replacement required for writable use. Export the $readableUserBytes B of readable data via JSON/PDF report and provision a fresh ${profile.recommendedReplacement}."
            anyOtpLocked ->
                "Partial OTP lock detected (${security.decodedLockState?.lockedUserPagesCount ?: "?"} locked pages). Remaining unlocked pages may still be usable, or migrate cleanly to ${profile.recommendedReplacement}."
            isEncryptedCard ->
                "Do not attempt to clone or bypass access cards. Request issuer-managed credential reissuance or plan a migration to ${profile.recommendedReplacement}."
            security.passwordProtectionConfigured == true ->
                "If you possess the owner password, authenticate to update AUTH0=0xFF or rotate PWD. If the password is lost, replace with ${profile.recommendedReplacement}."
            else ->
                "Tag is writable or unverified; keep an encrypted diagnostic backup before reconfiguring or migrating to ${profile.recommendedReplacement}."
        }

        val forgottenPasswordGuidance = when {
            isNtag21x -> listOf(
                "NXP NTAG21x stores the 32-bit PWD in a write-only hardware register; NXP does not provide a factory backdoor or master reset command.",
                "If AUTHLIM is configured (currently ${security.authLimitAttempts ?: "unknown"}), avoid guessing passwords—exceeding AUTHLIM permanently locks protected pages.",
                "If AUTH0 (${security.auth0Page ?: "unknown"}) is set higher than Page 4 and PROT=0, lower pages may still be readable/usable depending on OTP lock bits.",
                "If the original owner password is permanently lost and CFGLCK or AUTH0 covers the required memory, replace the inlay with ${profile.recommendedReplacement}."
            )
            isEncryptedCard -> listOf(
                "Access card keys reside inside hardware-protected key slots and cannot be recovered by the cardholder.",
                "Contact the credential issuer or physical access administrator to revoke the lost credential and issue a newly provisioned badge."
            )
            else -> listOf(
                "Consult the manufacturer datasheet (${profile.datasheetReference}) for documented password reset conditions.",
                "If the tag is unrecoverable without its original password, replace the tag and maintain an encrypted offline record of future owner credentials."
            )
        }

        val permanentLockAssessment = when (security.otpMemoryLockState) {
            OtpMemoryLockState.FULL_OTP_LOCK -> {
                "FULL OTP LOCK CONFIRMED: All ${security.decodedLockState?.totalUserPagesCount ?: "?"} user pages are permanently locked in silicon. Currently $readableUserBytes B remains readable for read-only workflows; physical replacement (${profile.recommendedReplacement}) is mandatory for rewritable storage."
            }
            OtpMemoryLockState.PARTIAL_OTP_LOCK -> {
                val decoded = security.decodedLockState
                val lockedRanges = decoded?.lockedRanges?.joinToString(", ") { it.rangeLabel() } ?: "selected pages"
                "PARTIAL OTP LOCK CONFIRMED: Permanently locked regions ($lockedRanges) cannot be unlocked. Unlocked user pages outside those ranges remain configurable unless gated by AUTH0 or CC read-only."
            }
            OtpMemoryLockState.NONE -> {
                if (cfgPermanentlyLocked) {
                    "User memory OTP lock bits are clear, but CFGLCK=1 permanently freezes CFG0/CFG1 configuration registers."
                } else if (security.ndefWriteState == NdefWriteCapabilityState.NDEF_READ_ONLY) {
                    "Inspected OTP lock bytes are clear (00), yet Android NDEF reports read-only. Inspect Capability Container Byte 3 (0x0F) or AUTH0 write protection before assuming permanent hardware locking."
                } else {
                    "Verified clear: Static and dynamic OTP lock bits are clear (0x00) in inspected pages."
                }
            }
            OtpMemoryLockState.UNKNOWN ->
                "OTP lock pages were not completely readable (e.g. dynamic lock page hidden behind AUTH0 or chip does not expose raw lock pages). Permanent lock status cannot be confirmed or ruled out."
            OtpMemoryLockState.NOT_APPLICABLE ->
                "This chip family (${chip.chipDisplayName}) uses sector/application key access controls rather than Type 2 OTP lock bit arrays."
        }

        val encryptedAccessCardGuidance = when {
            isEncryptedCard -> listOf(
                "Verify whether this credential belongs to an organization, transit network, or building access controller.",
                "Follow issuer-managed administrative recovery: authenticate with authorized enterprise management software or request credential reissuance.",
                "For MIFARE Classic deployments, plan a security migration to MIFARE DESFire EV2/EV3 with AES-128 diversified keys."
            )
            else -> listOf(
                "This transponder is not classified as an enterprise cryptographic access card; standard NFC Forum owner management procedures apply."
            )
        }

        val nextSteps = when (category) {
            RecoveryCategory.RECOVERABLE_CONFIGURATION -> listOf(
                "Export a baseline diagnostic report before writing changes.",
                "Use Tag Explorer to write verified NDEF records or configure documented owner password protection.",
                "Record any password in your own password manager before applying AUTH0 or CFGLCK."
            )
            RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS -> listOf(
                "Retrieve the legitimate owner password or issuer key from your authorized credential manager.",
                "On NTAG21x with known password and CFGLCK=0: authenticate via PWD_AUTH, then update AUTH0=0xFF to remove protection or rotate PWD.",
                "If credentials are lost: export readable public data and provision a replacement (${profile.recommendedReplacement})."
            )
            RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION -> listOf(
                "Export a Recovery Assessment Report (JSON/PDF) capturing the $readableUserBytes B of readable content.",
                "Keep using the tag strictly for read-only workflows if the stored NDEF payload is still valid.",
                "For writable use, migrate the payload to a fresh ${profile.recommendedReplacement}."
            )
            RecoveryCategory.UNSUPPORTED_RECOVERY,
            RecoveryCategory.UNKNOWN_SECURITY_STATUS -> listOf(
                "Re-scan the tag steadily centered over the device's NFC antenna to verify all lock/config pages.",
                "Inspect Page 3 (Capability Container) and Page 2/Dynamic Lock bytes in Memory Studio.",
                "Use an external USB CCID or PN532 reader in Hardware Lab if native Android NFC lacks full protocol framing."
            )
        }

        return RecoveryPlan(
            category = category,
            headline = headline,
            summary = summary,
            forgottenPasswordGuidance = forgottenPasswordGuidance,
            permanentLockAssessment = permanentLockAssessment,
            encryptedAccessCardGuidance = encryptedAccessCardGuidance,
            recommendedNextSteps = nextSteps,
            ethicalSafeguardNotice = ethicalNotice,
            capabilityMatrix = capabilityMatrix,
            migrationRecommendation = migrationRecommendation,
            recommendedReplacementChip = profile.recommendedReplacement,
            canModifyWithCredentials = canModifyWithCredentials,
            readableUserBytesEstimate = readableUserBytes
        )
    }

    private fun buildCapabilityMatrix(
        chip: ChipIdentification,
        memory: MemoryLayout,
        security: SecurityAnalysis,
        isNtag21x: Boolean,
        isEncryptedCard: Boolean,
        readableUserBytes: Int,
        recommendedReplacement: String
    ): List<RecoveryCapabilityItem> {
        val items = mutableListOf<RecoveryCapabilityItem>()

        // 1. Read accessible memory / NDEF
        items += if (readableUserBytes > 0) {
            RecoveryCapabilityItem(
                capability = "Read Public Memory / NDEF",
                verdict = CapabilityVerdict.POSSIBLE,
                reason = "$readableUserBytes B readable (${memory.inaccessiblePagesCount} page(s) inaccessible/write-only)."
            )
        } else {
            RecoveryCapabilityItem(
                capability = "Read Public Memory / NDEF",
                verdict = if (security.authRequired == true) CapabilityVerdict.REQUIRES_CREDENTIALS else CapabilityVerdict.UNKNOWN,
                reason = "No readable user pages returned in unauthenticated read-only scan."
            )
        }

        // 2. Write or reformat user memory
        items += when {
            security.otpMemoryLockState == OtpMemoryLockState.FULL_OTP_LOCK ->
                RecoveryCapabilityItem(
                    capability = "Rewrite / Reformat User Memory",
                    verdict = CapabilityVerdict.IMPOSSIBLE_PERMANENT,
                    reason = "All user pages are permanently OTP-locked in hardware."
                )
            security.otpMemoryLockState == OtpMemoryLockState.PARTIAL_OTP_LOCK ->
                RecoveryCapabilityItem(
                    capability = "Rewrite / Reformat User Memory",
                    verdict = if (security.passwordProtectionConfigured == true) CapabilityVerdict.REQUIRES_CREDENTIALS else CapabilityVerdict.IMPOSSIBLE_PERMANENT,
                    reason = "OTP-locked pages (${security.decodedLockState?.lockedUserPagesCount ?: "?"}) cannot be overwritten; only unlocked pages outside lock ranges can change."
                )
            isEncryptedCard || security.passwordProtectionConfigured == true ->
                RecoveryCapabilityItem(
                    capability = "Rewrite / Reformat User Memory",
                    verdict = CapabilityVerdict.REQUIRES_CREDENTIALS,
                    reason = "Requires valid owner password (PWD_AUTH) or issuer cryptographic keys."
                )
            security.ndefWriteState == NdefWriteCapabilityState.WRITABLE && security.otpMemoryLockState == OtpMemoryLockState.NONE ->
                RecoveryCapabilityItem(
                    capability = "Rewrite / Reformat User Memory",
                    verdict = CapabilityVerdict.POSSIBLE,
                    reason = "NDEF is writable and inspected OTP lock bits are clear."
                )
            else ->
                RecoveryCapabilityItem(
                    capability = "Rewrite / Reformat User Memory",
                    verdict = CapabilityVerdict.UNKNOWN,
                    reason = "Write status (${security.ndefWriteState.label}) or lock pages require verification."
                )
        }

        // 3. Modify security configuration (AUTH0 / ACCESS / Keys)
        items += when {
            security.configLockState == ConfigLockState.PERMANENTLY_LOCKED ->
                RecoveryCapabilityItem(
                    capability = "Modify Config Registers (AUTH0 / ACCESS)",
                    verdict = CapabilityVerdict.IMPOSSIBLE_PERMANENT,
                    reason = "CFGLCK=1 permanently freezes configuration pages in silicon."
                )
            isNtag21x && security.passwordProtectionConfigured == true ->
                RecoveryCapabilityItem(
                    capability = "Modify Config Registers (AUTH0 / ACCESS)",
                    verdict = CapabilityVerdict.REQUIRES_CREDENTIALS,
                    reason = "CFGLCK is not set; authenticating with known 32-bit PWD allows updating AUTH0 or rotating credentials."
                )
            isNtag21x && security.configLockState == ConfigLockState.UNLOCKED && security.passwordProtectionConfigured == false ->
                RecoveryCapabilityItem(
                    capability = "Modify Config Registers (AUTH0 / ACCESS)",
                    verdict = CapabilityVerdict.POSSIBLE,
                    reason = "CFG0/CFG1 are unlocked and no password is set."
                )
            isEncryptedCard ->
                RecoveryCapabilityItem(
                    capability = "Rotate Card Keys / Access Conditions",
                    verdict = CapabilityVerdict.REQUIRES_CREDENTIALS,
                    reason = "Issuer PICC Master Key or Sector Key A/B credentials required."
                )
            else ->
                RecoveryCapabilityItem(
                    capability = "Modify Security Configuration",
                    verdict = CapabilityVerdict.UNKNOWN,
                    reason = "Config lock state (${security.configLockState.label}) is not configurable via generic Android APIs."
                )
        }

        // 4. Reverse OTP Lock / Recover Forgotten Password
        items += RecoveryCapabilityItem(
            capability = "Clear OTP Lock Bits / Recover Lost Password",
            verdict = CapabilityVerdict.IMPOSSIBLE_PERMANENT,
            reason = "Hardware OTP fuses are irreversible and ${chip.manufacturer} provides no backdoor to read write-only PWD/key slots."
        )

        // 5. Migrate readable payload to replacement tag
        items += RecoveryCapabilityItem(
            capability = "Export & Migrate to Replacement Tag",
            verdict = if (readableUserBytes > 0) CapabilityVerdict.POSSIBLE else CapabilityVerdict.UNKNOWN,
            reason = if (readableUserBytes > 0) {
                "Export $readableUserBytes B of readable data and write to $recommendedReplacement."
            } else {
                "Requires readable payload or original source content to provision $recommendedReplacement."
            }
        )

        return items
    }
}
