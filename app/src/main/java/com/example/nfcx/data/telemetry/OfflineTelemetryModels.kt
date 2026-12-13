package com.example.nfcx.data.telemetry

import com.example.nfcx.data.local.DiagnosticEventEntity
import kotlinx.serialization.Serializable

object TelemetryEventTypes {
    const val SESSION_START = "SESSION_START"
    const val SCAN = "SCAN"
    const val WRITE = "WRITE"
    const val READER_PROBE = "READER_PROBE"
}

@Serializable
data class OfflineTelemetrySummary(
    val totalSessions: Int = 0,
    val totalScans: Int = 0,
    val liveHardwareScans: Int = 0,
    val simulatedScans: Int = 0,
    val averageScanLatencyMs: Long = 0L,
    val tagFamilyDistribution: Map<String, Int> = emptyMap(),
    val confidenceDistribution: Map<String, Int> = emptyMap(),
    val writeCompleteSuccess: Int = 0,
    val writePartialConfig: Int = 0,
    val writeAbortedBeforeWrite: Int = 0,
    val writeFailed: Int = 0,
    val readerProbeTotal: Int = 0,
    val readerProbeSucceeded: Int = 0,
    val localCrashCount: Int = 0,
    val crashFreeSessionPercent: Int = 100
) {
    val totalWriteAttempts: Int
        get() = writeCompleteSuccess + writePartialConfig + writeAbortedBeforeWrite + writeFailed
}

@Serializable
data class SanitizedCrashEntry(
    val fileName: String,
    val timestampUtc: String,
    val exceptionType: String,
    val sanitizedSummary: String
)

@Serializable
data class OfflineTelemetryExportBundle(
    val appVersion: String,
    val exportedAtUtc: String,
    val privacyNotice: String = "100% local offline diagnostic aggregate. Contains zero tag UIDs, NDEF contents, passwords, or keys.",
    val summary: OfflineTelemetrySummary,
    val recentCrashes: List<SanitizedCrashEntry>
)

/**
 * Pure-JVM aggregator turning local Room diagnostic events into structured metrics.
 */
object TelemetryAggregator {

    fun summarize(
        events: List<DiagnosticEventEntity>,
        localCrashCount: Int
    ): OfflineTelemetrySummary {
        val sessions = events.count { it.eventType == TelemetryEventTypes.SESSION_START }
        val scans = events.filter { it.eventType == TelemetryEventTypes.SCAN }
        val writes = events.filter { it.eventType == TelemetryEventTypes.WRITE }
        val probes = events.filter { it.eventType == TelemetryEventTypes.READER_PROBE }

        val liveScans = scans.count { !it.isSimulated }
        val simScans = scans.count { it.isSimulated }
        val avgLatency = if (scans.isNotEmpty()) {
            scans.map { it.latencyMs }.average().toLong()
        } else 0L

        val familyCounts = scans.groupingBy { it.category }.eachCount()
            .toList()
            .sortedByDescending { it.second }
            .toMap()

        val confidenceCounts = scans.groupingBy { it.outcome }.eachCount()
            .toList()
            .sortedByDescending { it.second }
            .toMap()

        val writeComplete = writes.count { it.outcome == "COMPLETE_SUCCESS" }
        val writePartial = writes.count { it.outcome == "PARTIAL_CONFIGURATION" }
        val writeAborted = writes.count { it.outcome == "ABORTED_BEFORE_WRITE" }
        val writeFailed = writes.count { it.outcome == "FAILED" }

        val probeSuccess = probes.count {
            it.outcome == "OPERATIONAL" || it.outcome == "PROTOCOL_INITIALIZED"
        }

        val effectiveSessions = maxOf(sessions, 1)
        val crashFreePercent = (((effectiveSessions - localCrashCount).coerceAtLeast(0).toDouble() / effectiveSessions) * 100.0)
            .toInt()
            .coerceIn(0, 100)

        return OfflineTelemetrySummary(
            totalSessions = sessions,
            totalScans = scans.size,
            liveHardwareScans = liveScans,
            simulatedScans = simScans,
            averageScanLatencyMs = avgLatency,
            tagFamilyDistribution = familyCounts,
            confidenceDistribution = confidenceCounts,
            writeCompleteSuccess = writeComplete,
            writePartialConfig = writePartial,
            writeAbortedBeforeWrite = writeAborted,
            writeFailed = writeFailed,
            readerProbeTotal = probes.size,
            readerProbeSucceeded = probeSuccess,
            localCrashCount = localCrashCount,
            crashFreeSessionPercent = crashFreePercent
        )
    }
}
