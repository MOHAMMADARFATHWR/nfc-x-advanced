package com.example.nfcx.domain.engine

import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.ChipIdentification
import com.example.nfcx.domain.model.MemoryLayout
import com.example.nfcx.domain.model.RecoveryCategory
import com.example.nfcx.domain.model.RecoveryPlan
import com.example.nfcx.domain.model.SecurityAnalysis

/**
 * Authorized Recovery Assistant Engine.
 * Classifies tag state into one of five rigorous recovery categories and provides
 * legitimate, manufacturer-documented owner/issuer recovery workflows.
 */
class AuthorizedRecoveryEngine {

    private val ethicalNotice =
        "NFC-X Advanced strictly follows ethical cybersecurity boundaries: no password brute-forcing, key extraction, cryptographic bypasses, replay attacks, or access-card cloning."

    fun buildRecoveryPlan(
        chip: ChipIdentification,
        memory: MemoryLayout,
        security: SecurityAnalysis
    ): RecoveryPlan {
        val isNtag21x = chip.chipFamily in setOf(ChipFamily.NTAG213, ChipFamily.NTAG215, ChipFamily.NTAG216)
        val isEncryptedCard = chip.chipFamily in setOf(
            ChipFamily.MIFARE_CLASSIC_MINI,
            ChipFamily.MIFARE_CLASSIC_1K,
            ChipFamily.MIFARE_CLASSIC_4K,
            ChipFamily.MIFARE_PLUS,
            ChipFamily.MIFARE_DESFIRE_EV1,
            ChipFamily.MIFARE_DESFIRE_EV2_EV3
        )

        val category = when {
            security.permanentLockDetected && (security.configLocked == true || memory.inaccessiblePagesCount > 2) ->
                RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION
            security.permanentLockDetected ->
                RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION
            isEncryptedCard ->
                RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS
            isNtag21x && security.passwordProtectionConfigured == true ->
                RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS
            isNtag21x && security.passwordProtectionConfigured == false ->
                RecoveryCategory.RECOVERABLE_CONFIGURATION
            security.authRequired == null && security.passwordProtectionConfigured == null ->
                RecoveryCategory.UNKNOWN_SECURITY_STATUS
            else ->
                RecoveryCategory.UNSUPPORTED_RECOVERY
        }

        val headline = when (category) {
            RecoveryCategory.RECOVERABLE_CONFIGURATION ->
                "Tag Configuration Is Open & Reprogrammable"
            RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS ->
                "Authorized Credentials Required for Modification"
            RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION ->
                "One-Time Hardware Lock Bits Are Permanently Set"
            RecoveryCategory.UNSUPPORTED_RECOVERY ->
                "Manufacturer-Supported Recovery Not Available"
            RecoveryCategory.UNKNOWN_SECURITY_STATUS ->
                "Security Registers Incomplete or Unverified"
        }

        val summary = when (category) {
            RecoveryCategory.RECOVERABLE_CONFIGURATION ->
                "Detected ${chip.chipDisplayName} with clear lock bits and no active password gate. As the tag owner, you can reformat NDEF, overwrite user memory, or configure new access controls directly."
            RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS ->
                "Detected ${chip.chipDisplayName} with active authentication protection. Modification or credential rotation requires the legitimate owner password or issuer key."
            RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION ->
                "Hardware lock fuses on ${chip.chipDisplayName} are permanently blown (OTP). Locked pages cannot be unlocked in software; evaluate remaining readable/unlocked capacity or replace the tag."
            RecoveryCategory.UNSUPPORTED_RECOVERY ->
                "This transponder family (${chip.chipDisplayName}) does not expose a documented Android reset mechanism for its current protection state."
            RecoveryCategory.UNKNOWN_SECURITY_STATUS ->
                "Key security configuration pages could not be verified. Confirm physical alignment and chip family before taking recovery action."
        }

        val forgottenPasswordGuidance = when {
            isNtag21x -> listOf(
                "NXP NTAG21x stores the 32-bit PWD in a write-only hardware register; NXP does not provide a factory backdoor or master reset command.",
                "If AUTHLIM is configured (currently ${security.authLimitAttempts ?: "unknown"}), avoid guessing passwords—exceeding AUTHLIM permanently locks protected pages.",
                "If AUTH0 (${security.auth0Page ?: "unknown"}) is set higher than Page 4 and PROT=0, lower pages may still be readable/usable depending on lock bits.",
                "If the original owner password is permanently lost and CFGLCK or AUTH0 covers the required memory, replace the inexpensive NTAG21x inlay and provision a documented key vault."
            )
            isEncryptedCard -> listOf(
                "Access card keys reside inside hardware-protected key slots and cannot be recovered by the cardholder.",
                "Contact the credential issuer or physical access administrator to revoke the lost credential and issue a newly provisioned badge."
            )
            else -> listOf(
                "Consult the manufacturer datasheet (${chip.manufacturer}) for documented password reset conditions.",
                "If the tag is unrecoverable without its original password, replace the tag and maintain an encrypted offline record of future owner credentials."
            )
        }

        val permanentLockAssessment = when {
            security.permanentLockDetected -> {
                val readablePct = if ((memory.totalCapacityBytes ?: 0) > 0) {
                    (memory.accessibleBytes * 100) / (memory.totalCapacityBytes ?: 1)
                } else 0
                "Hardware lock bits are irreversible. Currently $readablePct% (${memory.accessibleBytes} B) of tag memory remains readable for read-only identification or static NDEF URLs. If rewritable storage is required, physical tag replacement is mandatory."
            }
            else ->
                "No permanent hardware lock bits were detected in accessible pages. User memory remains configurable subject to any active authentication requirements."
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
                "Keep a secure offline backup of any password configured before applying CFGLCK."
            )
            RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS -> listOf(
                "Retrieve the legitimate owner password or issuer key from your authorized credential manager.",
                "On NTAG21x with known password: authenticate once via PWD_AUTH, then update AUTH0=0xFF to remove protection or rotate PWD.",
                "If credentials are lost: decommission the tag and issue a replacement."
            )
            RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION -> listOf(
                "Keep using the tag strictly for read-only workflows if the stored NDEF payload is still valid.",
                "If payload updates are needed, migrate the NDEF content to a fresh programmable tag using Tag Explorer."
            )
            RecoveryCategory.UNSUPPORTED_RECOVERY,
            RecoveryCategory.UNKNOWN_SECURITY_STATUS -> listOf(
                "Re-scan the tag steadily centered over the device's NFC antenna to rule out RF framing loss.",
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
            ethicalSafeguardNotice = ethicalNotice
        )
    }
}
