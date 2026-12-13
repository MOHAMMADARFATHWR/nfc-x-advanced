package com.example.nfcx

import com.example.nfcx.domain.detection.IntelligentNfcDetectionEngine
import com.example.nfcx.domain.detection.IsoManufacturerRegistry
import com.example.nfcx.domain.engine.DiagnosticsEngine
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.IdentificationConfidence
import com.example.nfcx.domain.model.MemorySectionType
import com.example.nfcx.domain.model.NfcTechnology
import com.example.nfcx.domain.model.RawTagSnapshot
import com.example.nfcx.nfc.DesfireVersionAssembler
import com.example.nfcx.nfc.SimulatedTagProfiles
import com.example.nfcx.security.ReportExporter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-JVM edge-case tests covering:
 *  - DESFire 3-frame GET_VERSION (90 60 -> 90 AF -> 90 AF -> 91 00) reassembly & loop/error guards
 *  - Anomaly table checks (random UID 0x08, SAK 0x88 compatible Classic, CC vs GET_VERSION mismatch)
 *  - Memory heatmap section mapping & CSV/JSON export sanitization
 */
class ProtocolEdgeCasesAndExportTest {

    private val detectionEngine = IntelligentNfcDetectionEngine()
    private val diagnosticsEngine = DiagnosticsEngine()
    private val exporter = ReportExporter()

    @Test
    fun `DESFire 3-frame GET_VERSION reassembles 28 bytes and decodes HW, SW, and production date`() {
        val frame1Hw = HexUtils.hexToBytes("04 01 01 12 00 1A 05 91 AF") // EV2 8KB HW
        val frame2Sw = HexUtils.hexToBytes("04 01 01 02 01 1A 05 91 AF") // SW 02.01
        val frame3Prod = HexUtils.hexToBytes("04 51 62 73 84 95 06 B1 B2 B3 B4 B5 24 25 91 00") // W24/2025

        val sentCommands = mutableListOf<String>()
        var idx = 0
        val responses = listOf(frame1Hw, frame2Sw, frame3Prod)

        val result = DesfireVersionAssembler.readFullVersion { cmd ->
            sentCommands += HexUtils.bytesToHex(cmd)
            responses.getOrNull(idx++)
        }

        assertTrue(result.complete)
        assertEquals(3, result.framesReceived)
        assertEquals(28, result.payloadBytes.size)
        assertEquals("9100", result.lastStatusWordHex)
        assertEquals(
            listOf("90 60 00 00 00", "90 AF 00 00 00", "90 AF 00 00 00"),
            sentCommands
        )

        val snapshot = RawTagSnapshot(
            uidHex = "04:51:62:73:84:95:06",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.ISO_DEP),
            atqaHex = "0344",
            sakHex = "20",
            desfireVersionHex = result.payloadHex
        )
        val id = detectionEngine.identify(snapshot)
        assertEquals(ChipFamily.MIFARE_DESFIRE_EV2_EV3, id.chipFamily)
        assertEquals(IdentificationConfidence.CONFIRMED, id.confidence)
        assertEquals(8192, id.totalCapacityBytes)
        val decodedVer = id.decodedProtocolDetails["DESFire GET_VERSION"].orEmpty()
        assertTrue(decodedVer.contains("SW=02.01"))
        assertTrue(decodedVer.contains("Prod=W24/2025"))
    }

    @Test
    fun `DESFire GET_VERSION aborts cleanly on unexpected status word and enforces 3-frame loop guard`() {
        // 1. Unexpected SW on Frame 1 (6A 81 Function Not Supported)
        val unsupported = DesfireVersionAssembler.readFullVersion {
            HexUtils.hexToBytes("6A 81")
        }
        assertFalse(unsupported.complete)
        assertEquals(0, unsupported.framesReceived)
        assertEquals("6A81", unsupported.lastStatusWordHex)
        assertEquals(0, unsupported.payloadBytes.size)

        // 2. Infinite 91 AF loop guard stops cleanly after 3 frames
        var calls = 0
        val loopGuarded = DesfireVersionAssembler.readFullVersion {
            calls++
            HexUtils.hexToBytes("04 01 01 01 00 18 05 91 AF")
        }
        assertFalse(loopGuarded.complete)
        assertEquals(DesfireVersionAssembler.MAX_FRAMES, calls)
        assertEquals(DesfireVersionAssembler.MAX_FRAMES, loopGuarded.framesReceived)
        assertTrue(loopGuarded.diagnosticNote.contains("loop guard", ignoreCase = true))
    }

    @Test
    fun `anomaly table flags random UID 0x08, SAK 0x88 compatible Classic, and CC capacity mismatch`() {
        // 1. Random 4-byte UID starting with 0x08 per ISO/IEC 14443-3A
        val randomUid = IsoManufacturerRegistry.inspect(
            RawTagSnapshot(uidHex = "08:11:22:33", techList = listOf(NfcTechnology.NFC_A))
        )
        assertTrue(randomUid.isRandomUid)
        assertTrue(randomUid.uidClassLabel.contains("Random", ignoreCase = true))

        // 2. NTAG213 with random 4-byte UID -> anomaly warning & confidence capped to PROBABLE
        val ntagRandomUid = RawTagSnapshot(
            uidHex = "08:11:22:33",
            techList = listOf(NfcTechnology.NFC_A),
            atqaHex = "0044",
            sakHex = "00",
            getVersionHex = "00 04 04 02 01 00 0F 03",
            readablePages = mapOf(3 to "E1 10 12 00")
        )
        val ntagId = detectionEngine.identify(ntagRandomUid)
        assertEquals(ChipFamily.NTAG213, ntagId.chipFamily)
        assertTrue(ntagId.confidenceBreakdown.hasAnomalyFlags)
        assertEquals(IdentificationConfidence.PROBABLE, ntagId.confidence)
        assertTrue(ntagId.confidenceScore <= 82)

        // 3. MIFARE Classic 1K with SAK 0x88 (Infineon/compatible) -> anomaly note & PROBABLE
        val compatClassic = RawTagSnapshot(
            uidHex = "05:AA:BB:CC",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_CLASSIC),
            atqaHex = "0004",
            sakHex = "88",
            mifareClassicSectorCount = 16,
            mifareClassicBlockCount = 64,
            mifareClassicSizeBytes = 1024
        )
        val classicId = detectionEngine.identify(compatClassic)
        assertEquals(ChipFamily.MIFARE_CLASSIC_1K, classicId.chipFamily)
        assertEquals(IdentificationConfidence.PROBABLE, classicId.confidence)
        assertTrue(classicId.confidenceBreakdown.hasAnomalyFlags)
        assertTrue(classicId.evidenceReasons.any { it.contains("0x88") })

        // 4. NTAG215 GET_VERSION (0x11) paired with NTAG213 CC (0x12) -> anomaly penalty
        val ccMismatch = RawTagSnapshot(
            uidHex = "04:AA:BB:CC:DD:EE:FF",
            techList = listOf(NfcTechnology.NFC_A),
            atqaHex = "0044",
            sakHex = "00",
            getVersionHex = "00 04 04 02 01 00 11 03",
            readablePages = mapOf(3 to "E1 10 12 00")
        )
        val mismatchId = detectionEngine.identify(ccMismatch)
        assertEquals(ChipFamily.NTAG215, mismatchId.chipFamily)
        assertTrue(mismatchId.confidenceBreakdown.hasAnomalyFlags)
        assertEquals(IdentificationConfidence.PROBABLE, mismatchId.confidence)
        assertTrue(mismatchId.confidenceScore <= 82)
    }

    @Test
    fun `memory heatmap classifies all NTAG213 sections and exporter neutralizes all CSV formulas and redacts secrets`() {
        val openReport = diagnosticsEngine.analyzeSnapshot(
            SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_open" }.snapshot
        )

        val pagesByIndex = openReport.memoryLayout.pages.associateBy { it.index }
        assertEquals(MemorySectionType.UID_MANUFACTURER, pagesByIndex[0]?.sectionType)
        assertEquals(MemorySectionType.LOCK_BYTES, pagesByIndex[2]?.sectionType)
        assertEquals(MemorySectionType.CAPABILITY_CONTAINER, pagesByIndex[3]?.sectionType)
        assertEquals(MemorySectionType.USER_MEMORY, pagesByIndex[4]?.sectionType)
        assertEquals(MemorySectionType.DYNAMIC_LOCK, pagesByIndex[40]?.sectionType)
        assertEquals(MemorySectionType.CONFIG_PAGE, pagesByIndex[41]?.sectionType)
        assertEquals(MemorySectionType.AUTH_SECRET, pagesByIndex[43]?.sectionType)

        // All dangerous spreadsheet formula prefixes must be neutralized
        listOf("=HYPERLINK(\"http://evil\")", "+1+1", "-2+3", "@SUM(A1:A2)", "\tCMD").forEach { payload ->
            val escaped = exporter.escapeCsvCell(payload)
            assertTrue("Expected formula neutralization for $payload, got $escaped", escaped.startsWith("\"'"))
        }
        // Quotes and newlines must be escaped safely
        assertEquals("\"line1 line2 \"\"quoted\"\"\"", exporter.escapeCsvCell("line1\nline2 \"quoted\""))

        // Even if a corrupted in-memory page accidentally populated AUTH_SECRET hexBytes, sanitizer must redact it
        val taintedPages = openReport.memoryLayout.pages.map { p ->
            if (p.sectionType == MemorySectionType.AUTH_SECRET) p.copy(hexBytes = "DE AD BE EF") else p
        }
        val taintedReport = openReport.copy(memoryLayout = openReport.memoryLayout.copy(pages = taintedPages))
        val sanitizedJson = exporter.toSanitizedJson(taintedReport, maskUid = true)
        val sanitizedCsv = exporter.toSanitizedCsv(taintedReport, maskUid = true)
        assertFalse(sanitizedJson.contains("DE AD BE EF"))
        assertFalse(sanitizedCsv.contains("DE AD BE EF"))
        assertTrue(sanitizedJson.contains("[REDACTED WRITE-ONLY]"))
    }
}
