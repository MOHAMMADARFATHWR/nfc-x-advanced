package com.example.nfcx.data.repository

import com.example.nfcx.data.local.ScanHistoryDao
import com.example.nfcx.data.local.ScanHistoryEntity
import com.example.nfcx.domain.model.DiagnosticSeverity
import com.example.nfcx.domain.model.TagScanReport
import com.example.nfcx.security.KeystoreCryptoManager
import com.example.nfcx.security.ReportExporter
import kotlinx.coroutines.flow.Flow
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

data class HistorySummaryItem(
    val id: String,
    val timestampMillis: Long,
    val uidDisplay: String,
    val chipDisplayName: String,
    val technologySummary: String,
    val confidenceLabel: String,
    val accessibleMemorySummary: String,
    val ndefSummaryText: String,
    val securitySummaryText: String,
    val readerType: String,
    val diagnosticsPassCount: Int,
    val diagnosticsTotalCount: Int,
    val isSimulated: Boolean,
    val isEncrypted: Boolean
)

/**
 * Repository coordinating encrypted Room persistence, decryption, and validated import/export.
 */
class ScanHistoryRepository(
    private val dao: ScanHistoryDao,
    private val cryptoManager: KeystoreCryptoManager,
    private val reportExporter: ReportExporter = ReportExporter(),
    private val json: Json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
) {

    fun observeHistoryEntities(): Flow<List<ScanHistoryEntity>> = dao.observeAll()

    fun observeCount(): Flow<Int> = dao.observeCount()

    suspend fun saveReport(report: TagScanReport, encrypt: Boolean = true) {
        val sanitized = reportExporter.sanitizeReport(report, maskUid = false)
        val rawJson = json.encodeToString(sanitized)
        val (payloadData, ivBase64, actuallyEncrypted) = if (encrypt) {
            val enc = cryptoManager.encrypt(rawJson)
            Triple(enc.ciphertextBase64, enc.ivBase64, true)
        } else {
            Triple(rawJson, "", false)
        }

        val ndefText = if (sanitized.ndefSummary.isPresent && sanitized.ndefSummary.records.isNotEmpty()) {
            "${sanitized.ndefSummary.records.size} rec: ${sanitized.ndefSummary.records.first().recordKind.label}"
        } else {
            "No NDEF records"
        }

        val entity = ScanHistoryEntity(
            id = sanitized.id,
            timestampMillis = sanitized.timestampMillis,
            uidDisplay = sanitized.uidHex,
            chipDisplayName = sanitized.chipIdentification.chipDisplayName,
            technologySummary = sanitized.chipIdentification.detectedTechnologies.joinToString(", ") { it.name },
            confidenceLabel = "${sanitized.chipIdentification.confidence.label} (${sanitized.chipIdentification.confidenceScore}%)",
            accessibleMemorySummary = "${sanitized.memoryLayout.accessibleBytes} B / ${sanitized.memoryLayout.totalCapacityBytes ?: "?"} B",
            ndefSummaryText = ndefText,
            securitySummaryText = sanitized.securityAnalysis.overallStatus,
            readerType = sanitized.readerType,
            diagnosticsPassCount = sanitized.diagnostics.count { it.severity == DiagnosticSeverity.PASS },
            diagnosticsTotalCount = sanitized.diagnostics.size,
            isSimulated = sanitized.isSimulated,
            isEncrypted = actuallyEncrypted,
            payloadData = payloadData,
            ivBase64 = ivBase64
        )
        dao.insert(entity)
    }

    suspend fun loadReportById(id: String): Result<TagScanReport> {
        val entity = dao.getById(id) ?: return Result.failure(NoSuchElementException("Scan record not found."))
        val jsonText = if (entity.isEncrypted) {
            cryptoManager.decrypt(entity.payloadData, entity.ivBase64).getOrElse {
                return Result.failure(it)
            }
        } else {
            entity.payloadData
        }
        return runCatching { json.decodeFromString<TagScanReport>(jsonText) }
    }

    suspend fun importValidatedJsonReport(rawJson: String, encrypt: Boolean = true): Result<TagScanReport> {
        val parsed = reportExporter.validateAndImportJson(rawJson).getOrElse { return Result.failure(it) }
        saveReport(parsed, encrypt = encrypt)
        return Result.success(parsed)
    }

    suspend fun deleteById(id: String) = dao.deleteById(id)

    suspend fun deleteAll() = dao.deleteAll()

    suspend fun purgeOlderThan(cutoffMillis: Long): Int = dao.deleteOlderThan(cutoffMillis)
}
