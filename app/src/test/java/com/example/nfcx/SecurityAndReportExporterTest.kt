package com.example.nfcx

import com.example.nfcx.domain.engine.DiagnosticsEngine
import com.example.nfcx.nfc.SimulatedTagProfiles
import com.example.nfcx.security.KeystoreCryptoManager
import com.example.nfcx.security.ReportExporter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityAndReportExporterTest {

    private val diagnosticsEngine = DiagnosticsEngine()
    private val exporter = ReportExporter()
    private val cryptoManager = KeystoreCryptoManager()

    @Test
    fun `keystore crypto manager encrypts with unique IVs and decrypts cleanly`() {
        val secretPayload = """{"id":"scan-1","uid":"04:AA:BB:CC:DD:EE:FF"}"""
        val enc1 = cryptoManager.encrypt(secretPayload)
        val enc2 = cryptoManager.encrypt(secretPayload)

        assertNotEquals(enc1.ivBase64, enc2.ivBase64)
        assertNotEquals(enc1.ciphertextBase64, enc2.ciphertextBase64)

        val dec1 = cryptoManager.decrypt(enc1.ciphertextBase64, enc1.ivBase64).getOrThrow()
        assertEquals(secretPayload, dec1)
    }

    @Test
    fun `report exporter sanitizes UID, neutralizes CSV formulas, and validates JSON imports`() {
        val report = diagnosticsEngine.analyzeSnapshot(
            SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag215_pwd" }.snapshot
        )

        val jsonMasked = exporter.toSanitizedJson(report, maskUid = true)
        assertTrue(jsonMasked.contains("04:XX:XX:XX:XX:XX:19"))
        assertFalse(jsonMasked.contains("04:A3:4F:2C:5E:80:19"))

        val reimported = exporter.validateAndImportJson(jsonMasked)
        assertTrue(reimported.isSuccess)
        assertEquals(report.id, reimported.getOrThrow().id)

        // Reject empty and oversized JSON files
        assertTrue(exporter.validateAndImportJson("").isFailure)
        assertTrue(exporter.validateAndImportJson(" ".repeat(ReportExporter.MAX_IMPORT_BYTES + 10)).isFailure)
        assertTrue(exporter.validateAndImportJson("""{"malicious":true}""").isFailure)

        // CSV formula injection neutralization
        assertEquals("\"'=CMD('calc')\"", exporter.escapeCsvCell("=CMD('calc')"))
        assertEquals("\"'+1+2\"", exporter.escapeCsvCell("+1+2"))
        val csv = exporter.toSanitizedCsv(report, maskUid = true)
        assertTrue(csv.contains("PageIndex,ByteOffset,Section"))
        assertTrue(csv.contains("04:XX:XX:XX:XX:XX:19"))
    }
}
