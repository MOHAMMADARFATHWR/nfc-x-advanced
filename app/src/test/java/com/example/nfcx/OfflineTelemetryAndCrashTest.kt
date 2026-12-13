package com.example.nfcx

import com.example.nfcx.data.local.DiagnosticEventEntity
import com.example.nfcx.data.telemetry.TelemetryAggregator
import com.example.nfcx.data.telemetry.TelemetryEventTypes
import com.example.nfcx.security.OfflineCrashRecorder
import java.io.File
import kotlin.io.path.createTempDirectory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-JVM tests for local-first offline analytics aggregation and sanitized crash recording.
 */
class OfflineTelemetryAndCrashTest {

    @Test
    fun `telemetry aggregator computes distributions, write outcomes, reader probes, and crash-free rate`() {
        val events = listOf(
            DiagnosticEventEntity(eventType = TelemetryEventTypes.SESSION_START, category = "APP", outcome = "STARTED", detailTag = "0.2.0-beta"),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.SESSION_START, category = "APP", outcome = "STARTED", detailTag = "0.2.0-beta"),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.SESSION_START, category = "APP", outcome = "STARTED", detailTag = "0.2.0-beta"),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.SESSION_START, category = "APP", outcome = "STARTED", detailTag = "0.2.0-beta"),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.SCAN, category = "NTAG213", outcome = "CONFIRMED", detailTag = "TYPE_2", latencyMs = 20L, isSimulated = false),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.SCAN, category = "NTAG213", outcome = "CONFIRMED", detailTag = "TYPE_2", latencyMs = 40L, isSimulated = true),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.SCAN, category = "MIFARE_CLASSIC_1K", outcome = "PROBABLE", detailTag = "PROPRIETARY", latencyMs = 30L, isSimulated = false),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.WRITE, category = "Write Text", outcome = "COMPLETE_SUCCESS", detailTag = "VERIFIED"),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.WRITE, category = "Configure NTAG Password", outcome = "PARTIAL_CONFIGURATION", detailTag = "UNVERIFIED"),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.WRITE, category = "Format Tag", outcome = "ABORTED_BEFORE_WRITE", detailTag = "UNVERIFIED"),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.WRITE, category = "Make Read-Only", outcome = "FAILED", detailTag = "UNVERIFIED"),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.READER_PROBE, category = "ACS ACR122U", outcome = "OPERATIONAL", detailTag = "EXTERNAL_HAL"),
            DiagnosticEventEntity(eventType = TelemetryEventTypes.READER_PROBE, category = "NXP PN532", outcome = "DETECTED", detailTag = "EXTERNAL_HAL")
        )

        val summary = TelemetryAggregator.summarize(events = events, localCrashCount = 1)

        assertEquals(4, summary.totalSessions)
        assertEquals(3, summary.totalScans)
        assertEquals(2, summary.liveHardwareScans)
        assertEquals(1, summary.simulatedScans)
        assertEquals(30L, summary.averageScanLatencyMs)
        assertEquals(2, summary.tagFamilyDistribution["NTAG213"])
        assertEquals(1, summary.tagFamilyDistribution["MIFARE_CLASSIC_1K"])
        assertEquals(2, summary.confidenceDistribution["CONFIRMED"])
        assertEquals(1, summary.confidenceDistribution["PROBABLE"])
        assertEquals(1, summary.writeCompleteSuccess)
        assertEquals(1, summary.writePartialConfig)
        assertEquals(1, summary.writeAbortedBeforeWrite)
        assertEquals(1, summary.writeFailed)
        assertEquals(4, summary.totalWriteAttempts)
        assertEquals(2, summary.readerProbeTotal)
        assertEquals(1, summary.readerProbeSucceeded)
        assertEquals(1, summary.localCrashCount)
        assertEquals(75, summary.crashFreeSessionPercent)
    }

    @Test
    fun `offline crash recorder redacts hex UIDs and secret hints and prunes old crash files`() {
        val tempDir: File = createTempDirectory("nfcx_crash_test").toFile()
        try {
            val recorder = OfflineCrashRecorder(tempDir)
            val sensitiveError = IllegalStateException(
                "Transceive failed for UID 04:A3:4F:2C:5E:80:19 with pwd=DEADBEEF and passphrase:mySecretWifi"
            )

            val crashFile = recorder.recordCrash("nfc-io", sensitiveError)
            assertTrue(crashFile.exists())

            val storedText = crashFile.readText(Charsets.UTF_8)
            assertFalse("UID must be redacted from local crash log", storedText.contains("04:A3:4F:2C:5E:80:19"))
            assertFalse("Password must be redacted from local crash log", storedText.contains("DEADBEEF"))
            assertFalse("Passphrase must be redacted from local crash log", storedText.contains("mySecretWifi"))
            assertTrue(storedText.contains("[REDACTED_HEX]"))
            assertTrue(storedText.contains("pwd=[REDACTED]"))
            assertTrue(storedText.contains("passphrase=[REDACTED]"))

            val listed = recorder.listCrashReports()
            assertEquals(1, listed.size)
            assertEquals("IllegalStateException", listed.first().exceptionType)

            val cleared = recorder.clearCrashReports()
            assertEquals(1, cleared)
            assertTrue(recorder.listCrashReports().isEmpty())
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
