package com.example.nfcx.domain.detection

import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.ChipIdentification
import com.example.nfcx.domain.model.ConfidenceBreakdown
import com.example.nfcx.domain.model.DetectionSignal
import com.example.nfcx.domain.model.IdentificationConfidence
import com.example.nfcx.domain.model.NfcForumTagType
import com.example.nfcx.domain.model.NfcTechnology
import com.example.nfcx.domain.model.RawTagSnapshot

/**
 * Deterministic weighted confidence scorer.
 * Enforces strict classification boundaries: a tag CANNOT achieve CONFIRMED status
 * without at least one hardware-confirmed protocol response AND zero fingerprint discrepancies.
 * Note: CONFIRMED represents protocol-level response confirmation, NOT cryptographic proof
 * of genuine silicon (which requires ECC READ_SIG 0x3C verification against vendor public keys).
 */
class ConfidenceScorer {

    fun score(signals: List<DetectionSignal>): Pair<IdentificationConfidence, ConfidenceBreakdown> {
        var baseProto = 0
        var hwProofPoints = 0
        var consistency = 0
        var penalty = 0
        var hasHardwareProof = false
        var hasAnomaly = false

        signals.forEach { sig ->
            if (sig.isHardwareProof) hasHardwareProof = true
            if (sig.isAnomalyWarning || sig.weightDelta < 0) {
                hasAnomaly = true
                penalty += sig.weightDelta
            } else {
                when (sig.category) {
                    "HardwareProof" -> hwProofPoints += sig.weightDelta
                    "Consistency" -> consistency += sig.weightDelta
                    else -> baseProto += sig.weightDelta
                }
            }
        }

        val rawSum = (baseProto + hwProofPoints + consistency + penalty).coerceIn(0, 100)
        // Without hardware-confirmed protocol response (or when a fingerprint discrepancy exists), cap score at 82 (PROBABLE)
        val boundedScore = if (!hasHardwareProof || hasAnomaly) rawSum.coerceAtMost(82) else rawSum

        val confidence = when {
            boundedScore >= 85 && hasHardwareProof && !hasAnomaly -> IdentificationConfidence.CONFIRMED
            boundedScore >= 60 -> IdentificationConfidence.PROBABLE
            boundedScore >= 30 -> IdentificationConfidence.LOW_CONFIDENCE
            else -> IdentificationConfidence.UNKNOWN
        }

        val breakdown = ConfidenceBreakdown(
            baseProtocolPoints = baseProto,
            hardwareSignaturePoints = hwProofPoints,
            consistencyPoints = consistency,
            anomalyPenaltyPoints = penalty,
            finalScore = boundedScore,
            hasAnomalyFlags = hasAnomaly,
            signals = signals
        )
        return confidence to breakdown
    }
}

/**
 * Production Intelligent NFC Detection Engine orchestrating modular rules across
 * ISO 14443-A/B, ISO 15693, FeliCa, MIFARE Classic/Plus/Ultralight/DESFire, and NTAG21x series.
 */
class IntelligentNfcDetectionEngine(
    private val rules: List<DetectionRule> = listOf(
        NtagSeriesRule(),
        MifareFamilyRule(),
        Iso14443BRule(),
        MultiProtocolFallbackRule()
    ),
    private val scorer: ConfidenceScorer = ConfidenceScorer()
) {

    fun identify(snapshot: RawTagSnapshot): ChipIdentification {
        val uidInfo = IsoManufacturerRegistry.inspect(snapshot)
        val candidates = rules.mapNotNull { it.evaluate(snapshot, uidInfo) }
        val winner = candidates.maxByOrNull { it.priority }

        val commands = mutableSetOf<String>()
        val protocolDetails = linkedMapOf<String, String>()
        val signals = mutableListOf<DetectionSignal>()

        if (winner != null) {
            commands += winner.commands
            protocolDetails.putAll(winner.protocolDetails)
            signals += winner.signals
        } else {
            signals += DetectionSignal(
                ruleId = "UNKNOWN_RF",
                category = "Protocol",
                weightDelta = if (snapshot.techList.isNotEmpty()) 25 else 5,
                explanation = "Insufficient protocol fingerprint to classify transponder beyond generic RF presence."
            )
        }

        if (snapshot.techList.contains(NfcTechnology.NDEF)) {
            commands += listOf("NDEF READ", "NDEF CAPACITY QUERY")
        }

        val (confidence, breakdown) = scorer.score(signals)
        val family = winner?.family ?: ChipFamily.UNKNOWN
        val forumType = winner?.forumType ?: NfcForumTagType.UNKNOWN
        val protocolConfirmed = confidence == IdentificationConfidence.CONFIRMED && !breakdown.hasAnomalyFlags

        val evidenceReasons = buildList {
            if (uidInfo.manufacturerByte != null) {
                add("UID manufacturer byte 0x${uidInfo.manufacturerByte.toString(16).uppercase().padStart(2, '0')} -> ${uidInfo.manufacturerName} (${uidInfo.uidClassLabel}).")
            } else {
                add("${uidInfo.uidClassLabel}: ${uidInfo.manufacturerName}.")
            }
            signals.forEach { add(it.explanation) }
            if (protocolConfirmed) {
                add("Scope note: Hardware-confirmed protocol response verified. Cryptographic silicon authenticity requires vendor ECC signature verification (e.g. READ_SIG 0x3C + NXP public key).")
            } else if (breakdown.hasAnomalyFlags) {
                add("Scope note: Fingerprint discrepancies are diagnostic evidence only and do not by themselves prove cloning or counterfeit silicon.")
            }
        }

        val totalCapacity = winner?.capacityOverrideBytes
            ?: snapshot.mifareClassicSizeBytes
            ?: family.totalCapacityBytes
            ?: snapshot.ndefMaxSizeBytes

        val accessibleBytes = snapshot.readablePages.values.sumOf { hex ->
            runCatching { HexUtils.hexToBytes(hex).size }.getOrDefault(0)
        }.let { pageBytes ->
            if (pageBytes > 0) pageBytes
            else snapshot.ndefRawBytesHex?.let { runCatching { HexUtils.hexToBytes(it).size }.getOrDefault(0) } ?: 0
        }

        val displayName = when {
            protocolConfirmed -> family.displayName
            breakdown.hasAnomalyFlags -> "${family.displayName} (Discrepancy Flagged)"
            else -> "${family.displayName} (Probable)"
        }

        return ChipIdentification(
            manufacturer = uidInfo.manufacturerName,
            chipFamily = family,
            chipDisplayName = displayName,
            forumType = forumType,
            confidence = confidence,
            confidenceScore = breakdown.finalScore,
            isConfirmedGenuine = protocolConfirmed,
            evidenceReasons = evidenceReasons,
            atqaHex = snapshot.atqaHex,
            sakHex = snapshot.sakHex,
            atsHex = snapshot.atsHex,
            getVersionHex = snapshot.getVersionHex ?: snapshot.desfireVersionHex,
            detectedTechnologies = snapshot.techList,
            supportedCommands = commands.toList(),
            totalCapacityBytes = totalCapacity,
            accessibleMemoryBytes = accessibleBytes,
            decodedProtocolDetails = protocolDetails,
            confidenceBreakdown = breakdown
        )
    }
}
