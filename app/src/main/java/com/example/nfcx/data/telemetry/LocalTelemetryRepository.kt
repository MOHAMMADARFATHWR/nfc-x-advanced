package com.example.nfcx.data.telemetry

import android.content.Context
import com.example.BuildConfig
import com.example.nfcx.data.local.DiagnosticEventDao
import com.example.nfcx.data.local.DiagnosticEventEntity
import com.example.nfcx.domain.model.ReaderCompatibilityStatus
import com.example.nfcx.domain.model.TagOperationResult
import com.example.nfcx.domain.model.TagScanReport
import com.example.nfcx.security.OfflineCrashRecorder
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * Local-first diagnostic telemetry repository.
 * Records non-identifying operational counts in Room only when the user opts in,
 * and exports sanitized JSON bundles on explicit user action.
 */
class LocalTelemetryRepository(
    private val dao: DiagnosticEventDao,
    private val crashRecorder: OfflineCrashRecorder,
    private val json: Json = Json {
        prettyPrint = true
        encodeDefaults = true
    }
) {

    fun observeSummary(): Flow<OfflineTelemetrySummary> =
        dao.observeRecentEvents().map { events ->
            TelemetryAggregator.summarize(
                events = events,
                localCrashCount = crashRecorder.listCrashReports().size
            )
        }

    suspend fun recordSessionStart(enabled: Boolean) {
        if (!enabled) return
        dao.insertEvent(
            DiagnosticEventEntity(
                eventType = TelemetryEventTypes.SESSION_START,
                category = "APP",
                outcome = "STARTED",
                detailTag = BuildConfig.VERSION_NAME
            )
        )
    }

    suspend fun recordScan(report: TagScanReport, enabled: Boolean) {
        if (!enabled) return
        dao.insertEvent(
            DiagnosticEventEntity(
                eventType = TelemetryEventTypes.SCAN,
                category = report.chipIdentification.chipFamily.name,
                outcome = report.chipIdentification.confidence.name,
                detailTag = report.chipIdentification.forumType.name,
                latencyMs = report.responseTimeMs,
                isSimulated = report.isSimulated
            )
        )
    }

    suspend fun recordWriteOutcome(result: TagOperationResult, enabled: Boolean) {
        if (!enabled) return
        dao.insertEvent(
            DiagnosticEventEntity(
                eventType = TelemetryEventTypes.WRITE,
                category = result.operationName,
                outcome = result.outcome.name,
                detailTag = if (result.success) "VERIFIED" else "UNVERIFIED"
            )
        )
    }

    suspend fun recordReaderProbe(
        readerFamily: String,
        status: ReaderCompatibilityStatus,
        enabled: Boolean
    ) {
        if (!enabled) return
        dao.insertEvent(
            DiagnosticEventEntity(
                eventType = TelemetryEventTypes.READER_PROBE,
                category = readerFamily,
                outcome = status.name,
                detailTag = "EXTERNAL_HAL"
            )
        )
    }

    suspend fun clearAllTelemetryAndCrashes() {
        dao.clearAll()
        crashRecorder.clearCrashReports()
    }

    suspend fun exportTelemetryJson(context: Context): Result<File> = runCatching {
        val events = dao.getRecentEvents()
        val crashes = crashRecorder.listCrashReports()
        val summary = TelemetryAggregator.summarize(events, crashes.size)
        val now = System.currentTimeMillis()
        val utc = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US).format(Date(now))
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date(now))

        val bundle = OfflineTelemetryExportBundle(
            appVersion = "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
            exportedAtUtc = utc,
            summary = summary,
            recentCrashes = crashes
        )

        val exportDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val target = File(exportDir, "nfcx_local_telemetry_$stamp.json").canonicalFile
        val canonicalBase = exportDir.canonicalPath + File.separator
        require(target.path.startsWith(canonicalBase)) { "Resolved export path escaped export directory." }

        target.writeText(json.encodeToString(bundle), Charsets.UTF_8)
        target
    }
}
