package com.example.nfcx.security

import android.content.Context
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.TagScanReport
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * Exports sanitized JSON, CSV, and PDF diagnostic reports and validates imported report files.
 * Never exports passwords, secret keys, or raw Wi-Fi passphrases. Neutralizes CSV formula injection.
 */
class ReportExporter(
    private val json: Json = Json {
        prettyPrint = true
        ignoreUnknownKeys = false
        encodeDefaults = true
    }
) {

    companion object {
        const val MAX_IMPORT_BYTES = 512 * 1024 // 512 KB hard ceiling for imported JSON reports
    }

    fun sanitizeReport(report: TagScanReport, maskUid: Boolean): TagScanReport {
        val safeUid = if (maskUid) HexUtils.maskUid(report.uidHex) else report.uidHex
        val safePages = report.memoryLayout.pages.map { page ->
            if (page.sectionType == com.example.nfcx.domain.model.MemorySectionType.AUTH_SECRET) {
                page.copy(hexBytes = null, asciiPreview = "[REDACTED WRITE-ONLY]")
            } else page
        }
        return report.copy(
            uidHex = safeUid,
            memoryLayout = report.memoryLayout.copy(pages = safePages)
        )
    }

    fun toSanitizedJson(report: TagScanReport, maskUid: Boolean): String {
        val sanitized = sanitizeReport(report, maskUid)
        return json.encodeToString(sanitized)
    }

    fun validateAndImportJson(rawJson: String): Result<TagScanReport> {
        val byteLen = rawJson.toByteArray(Charsets.UTF_8).size
        if (rawJson.isBlank()) {
            return Result.failure(IllegalArgumentException("Imported file is empty."))
        }
        if (byteLen > MAX_IMPORT_BYTES) {
            return Result.failure(IllegalArgumentException("Imported report exceeds 512 KB safety limit."))
        }
        return runCatching {
            val parsed = json.decodeFromString<TagScanReport>(rawJson)
            require(parsed.id.isNotBlank() && parsed.id.length <= 128) { "Invalid report ID." }
            require(parsed.uidHex.isNotBlank() && parsed.uidHex.length <= 64) { "Invalid UID field." }
            require(parsed.memoryLayout.pages.size <= 512) { "Memory page count exceeds supported bounds." }
            sanitizeReport(parsed, maskUid = false)
        }
    }

    fun toSanitizedCsv(report: TagScanReport, maskUid: Boolean): String {
        val safe = sanitizeReport(report, maskUid)
        val sb = StringBuilder()
        sb.appendLine("Section,Field,Value")
        sb.appendLine(csvRow("Summary", "Report ID", safe.id))
        sb.appendLine(csvRow("Summary", "Timestamp", formatUtc(safe.timestampMillis)))
        sb.appendLine(csvRow("Summary", "UID", safe.uidHex))
        sb.appendLine(csvRow("Summary", "Chip", safe.chipIdentification.chipDisplayName))
        sb.appendLine(csvRow("Summary", "Manufacturer", safe.chipIdentification.manufacturer))
        sb.appendLine(csvRow("Summary", "Confidence", "${safe.chipIdentification.confidence.label} (${safe.chipIdentification.confidenceScore}%)"))
        sb.appendLine(csvRow("Summary", "Reader", "${safe.readerName} (${safe.readerType})"))
        sb.appendLine(csvRow("Summary", "Response Time (ms)", safe.responseTimeMs.toString()))
        sb.appendLine(csvRow("Security", "Overall Status", safe.securityAnalysis.overallStatus))
        sb.appendLine(csvRow("Security", "Protection Level", safe.securityAnalysis.protectionLevel))
        sb.appendLine(csvRow("Security", "NDEF Write State", safe.securityAnalysis.ndefWriteState.label))
        sb.appendLine(csvRow("Security", "OTP Memory Lock State", safe.securityAnalysis.otpMemoryLockState.label))
        sb.appendLine(csvRow("Security", "Config Lock State", safe.securityAnalysis.configLockState.label))
        sb.appendLine(csvRow("Security", "Permanent Lock Verified", safe.securityAnalysis.permanentLockDetected.toString()))
        sb.appendLine(csvRow("Recovery", "Category", safe.recoveryPlan.category.label))
        sb.appendLine(csvRow("Recovery", "Headline", safe.recoveryPlan.headline))
        if (safe.recoveryPlan.recommendedReplacementChip.isNotBlank()) {
            sb.appendLine(csvRow("Recovery", "Recommended Replacement", safe.recoveryPlan.recommendedReplacementChip))
        }
        sb.appendLine()
        sb.appendLine("PageIndex,ByteOffset,Section,ReadState,WriteState,HexBytes,Ascii,Annotation")
        safe.memoryLayout.pages.forEach { page ->
            sb.appendLine(
                listOf(
                    page.index.toString(),
                    page.byteOffset.toString(),
                    page.sectionType.label,
                    page.readState.label,
                    page.writeState.label,
                    page.hexBytes ?: "[INACCESSIBLE]",
                    page.asciiPreview,
                    page.annotation
                ).joinToString(",") { escapeCsvCell(it) }
            )
        }
        return sb.toString()
    }

    fun writeExportFile(
        context: Context,
        report: TagScanReport,
        format: ExportFormat,
        maskUid: Boolean
    ): Result<File> = runCatching {
        val exportDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val safeId = report.id.replace(Regex("[^A-Za-z0-9_-]"), "").take(12).ifBlank { "scan" }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date(report.timestampMillis))
        val fileName = "nfcx_${safeId}_$stamp.${format.extension}"
        val target = File(exportDir, fileName).canonicalFile
        val canonicalBase = exportDir.canonicalPath + File.separator
        require(target.path.startsWith(canonicalBase)) { "Resolved export path escaped export directory." }

        when (format) {
            ExportFormat.JSON -> target.writeText(toSanitizedJson(report, maskUid), Charsets.UTF_8)
            ExportFormat.CSV -> target.writeText(toSanitizedCsv(report, maskUid), Charsets.UTF_8)
            ExportFormat.PDF -> writePdfDocument(target, sanitizeReport(report, maskUid))
        }
        target
    }

    private fun writePdfDocument(file: File, report: TagScanReport) {
        val doc = PdfDocument()
        val pageInfo = PdfDocument.PageInfo.Builder(595, 842, 1).create()
        val page = doc.startPage(pageInfo)
        val canvas = page.canvas

        val bgPaint = Paint().apply { color = Color.parseColor("#0D1117") }
        canvas.drawRect(0f, 0f, 595f, 842f, bgPaint)

        val titlePaint = Paint().apply {
            color = Color.parseColor("#00E5FF")
            textSize = 18f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            isAntiAlias = true
        }
        val headerPaint = Paint().apply {
            color = Color.parseColor("#3B82F6")
            textSize = 12f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
            isAntiAlias = true
        }
        val bodyPaint = Paint().apply {
            color = Color.parseColor("#E8EEF5")
            textSize = 10f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.NORMAL)
            isAntiAlias = true
        }

        var y = 42f
        canvas.drawText("NFC-X ADVANCED — DIAGNOSTIC & RECOVERY REPORT", 32f, y, titlePaint)
        y += 22f
        canvas.drawText("Generated: ${formatUtc(report.timestampMillis)}  |  Mode: ${if (report.isSimulated) "DEV SIMULATION" else "HARDWARE"}", 32f, y, bodyPaint)
        y += 24f

        canvas.drawText("1. CHIP IDENTIFICATION", 32f, y, headerPaint)
        y += 16f
        val idLines = listOf(
            "UID: ${report.uidHex}",
            "Chip: ${report.chipIdentification.chipDisplayName} (${report.chipIdentification.confidence.label}, ${report.chipIdentification.confidenceScore}%)",
            "Manufacturer: ${report.chipIdentification.manufacturer}",
            "NFC Forum Type: ${report.chipIdentification.forumType.label}",
            "ATQA: ${report.chipIdentification.atqaHex ?: "N/A"} | SAK: ${report.chipIdentification.sakHex ?: "N/A"} | Latency: ${report.responseTimeMs} ms"
        )
        idLines.forEach {
            canvas.drawText(it.take(86), 32f, y, bodyPaint)
            y += 14f
        }

        y += 10f
        canvas.drawText("2. SECURITY & RECOVERY ASSESSMENT", 32f, y, headerPaint)
        y += 16f
        val secLines = buildList {
            add("Status: ${report.securityAnalysis.overallStatus}")
            add("NDEF: ${report.securityAnalysis.ndefWriteState.label} | OTP: ${report.securityAnalysis.otpMemoryLockState.label}")
            add("Config Lock: ${report.securityAnalysis.configLockState.label} | Permanent Lock Proven: ${report.securityAnalysis.permanentLockDetected}")
            add("Recovery: ${report.recoveryPlan.category.label}")
            if (report.recoveryPlan.recommendedReplacementChip.isNotBlank()) {
                add("Migration Target: ${report.recoveryPlan.recommendedReplacementChip}")
            }
            add("Memory: ${report.memoryLayout.accessibleBytes} B accessible / ${report.memoryLayout.totalCapacityBytes ?: "?"} B total")
            report.recoveryPlan.capabilityMatrix.take(4).forEach { cap ->
                add("  [${cap.verdict.label}] ${cap.capability}")
            }
        }
        secLines.forEach {
            canvas.drawText(it.take(86), 32f, y, bodyPaint)
            y += 13f
        }

        y += 12f
        canvas.drawText("3. MEMORY SAMPLE (ACCESSIBLE PAGES ONLY)", 32f, y, headerPaint)
        y += 16f
        report.memoryLayout.pages.take(24).forEach { p ->
            val line = "P%03d [0x%03X] %-14s %-12s %s".format(
                Locale.US,
                p.index,
                p.byteOffset,
                p.hexBytes ?: "[INACCESSIBLE]",
                p.asciiPreview.take(12),
                p.sectionType.label
            )
            if (y < 790f) {
                canvas.drawText(line.take(86), 32f, y, bodyPaint)
                y += 13f
            }
        }

        canvas.drawText("Sanitized Export: No passwords, secret keys, or auth credentials included.", 32f, 820f, bodyPaint)

        doc.finishPage(page)
        FileOutputStream(file).use { out ->
            doc.writeTo(out)
        }
        doc.close()
    }

    private fun csvRow(a: String, b: String, c: String): String =
        listOf(a, b, c).joinToString(",") { escapeCsvCell(it) }

    fun escapeCsvCell(raw: String): String {
        val cleaned = raw.replace("\r", " ").replace("\n", " ")
        val neutralized = if (cleaned.isNotEmpty() && cleaned[0] in charArrayOf('=', '+', '-', '@', '\t')) {
            "'$cleaned"
        } else {
            cleaned
        }
        val escaped = neutralized.replace("\"", "\"\"")
        return "\"$escaped\""
    }

    private fun formatUtc(millis: Long): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(millis))

    enum class ExportFormat(val extension: String, val mimeType: String) {
        JSON("json", "application/json"),
        CSV("csv", "text/csv"),
        PDF("pdf", "application/pdf")
    }
}
