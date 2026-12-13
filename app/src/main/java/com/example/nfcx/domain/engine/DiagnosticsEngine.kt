package com.example.nfcx.domain.engine

import com.example.nfcx.domain.model.DiagnosticRuleResult
import com.example.nfcx.domain.model.DiagnosticSeverity
import com.example.nfcx.domain.model.IdentificationConfidence
import com.example.nfcx.domain.model.NfcTechnology
import com.example.nfcx.domain.model.RawTagSnapshot
import com.example.nfcx.domain.model.TagScanReport
import java.util.UUID

/**
 * Rule-based NFC Diagnostics Orchestrator.
 * Executes modular protocol, chip fingerprint, memory, NDEF, latency,
 * access-condition, and hardware compatibility rules to build a complete TagScanReport.
 */
class DiagnosticsEngine(
    private val chipEngine: ChipIdentificationEngine = ChipIdentificationEngine(),
    private val ndefEngine: NdefParserEngine = NdefParserEngine(),
    private val memoryEngine: MemoryAnalysisEngine = MemoryAnalysisEngine(),
    private val securityEngine: SecurityAnalyzerEngine = SecurityAnalyzerEngine(),
    private val recoveryEngine: AuthorizedRecoveryEngine = AuthorizedRecoveryEngine()
) {

    fun analyzeSnapshot(snapshot: RawTagSnapshot, timestampMillis: Long = System.currentTimeMillis()): TagScanReport {
        val chip = chipEngine.identify(snapshot)
        val ndef = ndefEngine.parseFromSnapshot(snapshot)
        val memory = memoryEngine.analyze(snapshot, chip)
        val security = securityEngine.analyze(snapshot, chip)
        val recovery = recoveryEngine.buildRecoveryPlan(chip, memory, security)

        val rules = mutableListOf<DiagnosticRuleResult>()

        // Rule 1: Protocol Identification
        rules += DiagnosticRuleResult(
            ruleId = "PROTO_01",
            category = "Protocol",
            severity = if (snapshot.techList.isNotEmpty()) DiagnosticSeverity.PASS else DiagnosticSeverity.ERROR,
            title = "Active RF Protocol Stack",
            detail = if (snapshot.techList.isNotEmpty()) {
                "Detected ${snapshot.techList.size} Android NFC tech adapter(s): ${snapshot.techList.joinToString { it.displayName }}."
            } else {
                "No supported NFC technologies reported by controller."
            },
            confidenceImpact = if (snapshot.techList.isNotEmpty()) 15 else -20
        )

        // Rule 2: Chip Fingerprint Verification
        rules += DiagnosticRuleResult(
            ruleId = "CHIP_02",
            category = "Fingerprint",
            severity = when (chip.confidence) {
                IdentificationConfidence.CONFIRMED -> DiagnosticSeverity.PASS
                IdentificationConfidence.PROBABLE -> DiagnosticSeverity.INFO
                IdentificationConfidence.LOW_CONFIDENCE -> DiagnosticSeverity.WARNING
                IdentificationConfidence.UNKNOWN -> DiagnosticSeverity.ERROR
            },
            title = "Chip Identification (${chip.confidence.label} • ${chip.confidenceScore}%)",
            detail = chip.evidenceReasons.joinToString(" "),
            confidenceImpact = if (chip.isConfirmedGenuine) 25 else 0
        )

        // Rule 3: Communication Latency & Timeout Analysis
        val latencySeverity = when {
            snapshot.responseTimeMs <= 0L -> DiagnosticSeverity.INFO
            snapshot.responseTimeMs < 120L -> DiagnosticSeverity.PASS
            snapshot.responseTimeMs < 350L -> DiagnosticSeverity.WARNING
            else -> DiagnosticSeverity.ERROR
        }
        rules += DiagnosticRuleResult(
            ruleId = "RF_03",
            category = "Timing",
            severity = latencySeverity,
            title = "RF Response Latency (${snapshot.responseTimeMs} ms)",
            detail = when (latencySeverity) {
                DiagnosticSeverity.PASS -> "Optimal RF coupling and transceive response timing (<120 ms)."
                DiagnosticSeverity.WARNING -> "Elevated transceive latency (${snapshot.responseTimeMs} ms). Check antenna alignment or metal interference."
                DiagnosticSeverity.ERROR -> "High latency / near-timeout (${snapshot.responseTimeMs} ms). Keep tag steady directly over NFC coil."
                else -> "Timing telemetry captured from tag session."
            }
        )

        // Rule 4: Memory Layout Validation
        rules += DiagnosticRuleResult(
            ruleId = "MEM_04",
            category = "Memory",
            severity = if (memory.accessibleBytes > 0) DiagnosticSeverity.PASS else DiagnosticSeverity.WARNING,
            title = "Memory Accessibility (${memory.accessibleBytes} B / ${memory.totalCapacityBytes ?: "?"} B)",
            detail = if (memory.inaccessiblePagesCount > 0) {
                "${memory.inaccessiblePagesCount} page(s)/block(s) are protected, write-only, or unreadable and were intentionally left blank."
            } else {
                "All inspectable user memory pages responded cleanly."
            }
        )

        // Rule 5: NDEF Validation
        rules += DiagnosticRuleResult(
            ruleId = "NDEF_05",
            category = "NDEF",
            severity = when {
                !ndef.isPresent -> DiagnosticSeverity.INFO
                ndef.validationIssues.isEmpty() -> DiagnosticSeverity.PASS
                else -> DiagnosticSeverity.WARNING
            },
            title = when {
                !ndef.isPresent -> "No NDEF Payload Present"
                ndef.validationIssues.isEmpty() -> "Valid NDEF Message (${ndef.records.size} record(s))"
                else -> "NDEF Structural Warning (${ndef.validationIssues.size} issue(s))"
            },
            detail = when {
                !ndef.isPresent -> "Tag does not currently contain a formatted NDEF message."
                ndef.validationIssues.isEmpty() -> "Used ${ndef.usedSizeBytes} B of ${ndef.maxSizeBytes ?: "?"} B capacity."
                else -> ndef.validationIssues.joinToString(" ")
            }
        )

        // Rule 6: Access Condition & Lock Interpretation
        rules += DiagnosticRuleResult(
            ruleId = "SEC_06",
            category = "Security",
            severity = when {
                security.permanentLockDetected -> DiagnosticSeverity.WARNING
                security.authRequired == true -> DiagnosticSeverity.INFO
                else -> DiagnosticSeverity.PASS
            },
            title = security.overallStatus,
            detail = "Protection: ${security.protectionLevel}. Recovery classification: ${recovery.category.label}."
        )

        // Rule 7: Hardware Compatibility Check
        val mifareClassicFallback = snapshot.sakHex?.equals("08", ignoreCase = true) == true &&
            !snapshot.techList.contains(NfcTechnology.MIFARE_CLASSIC)
        rules += DiagnosticRuleResult(
            ruleId = "HW_07",
            category = "Hardware",
            severity = if (mifareClassicFallback) DiagnosticSeverity.WARNING else DiagnosticSeverity.PASS,
            title = if (mifareClassicFallback) "MIFARE Classic Controller Restriction" else "Reader Compatibility Verified",
            detail = if (mifareClassicFallback) {
                "Tag advertises SAK 0x08 (MIFARE Classic), but this device's internal NFC chip does not expose MifareClassic APIs. Use a compatible USB CCID/PN532 reader in Hardware Lab."
            } else {
                "Session completed via ${snapshot.readerName} (${snapshot.readerType})."
            }
        )

        return TagScanReport(
            id = UUID.randomUUID().toString(),
            timestampMillis = timestampMillis,
            uidHex = snapshot.uidHex,
            readerType = snapshot.readerType,
            readerName = snapshot.readerName,
            responseTimeMs = snapshot.responseTimeMs,
            connectionStatus = snapshot.connectionStatus,
            chipIdentification = chip,
            memoryLayout = memory,
            ndefSummary = ndef,
            securityAnalysis = security,
            recoveryPlan = recovery,
            diagnostics = rules,
            isSimulated = snapshot.isSimulated
        )
    }
}
