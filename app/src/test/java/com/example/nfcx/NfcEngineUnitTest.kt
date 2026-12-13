package com.example.nfcx

import com.example.nfcx.domain.engine.AuthorizedRecoveryEngine
import com.example.nfcx.domain.engine.ChipIdentificationEngine
import com.example.nfcx.domain.engine.DiagnosticsEngine
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.engine.MemoryAnalysisEngine
import com.example.nfcx.domain.engine.NdefParserEngine
import com.example.nfcx.domain.engine.SecurityAnalyzerEngine
import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.IdentificationConfidence
import com.example.nfcx.domain.model.MemoryAccessState
import com.example.nfcx.domain.model.NdefRecordKind
import com.example.nfcx.domain.model.RecoveryCategory
import com.example.nfcx.nfc.ApduEngine
import com.example.nfcx.nfc.SimulatedTagProfiles
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NfcEngineUnitTest {

    private val chipEngine = ChipIdentificationEngine()
    private val ndefEngine = NdefParserEngine()
    private val memoryEngine = MemoryAnalysisEngine()
    private val securityEngine = SecurityAnalyzerEngine()
    private val recoveryEngine = AuthorizedRecoveryEngine()
    private val diagnosticsEngine = DiagnosticsEngine()
    private val apduEngine = ApduEngine()

    @Test
    fun `chip identification distinguishes confirmed NTAG215 from probable MIFARE Classic`() {
        val ntagSnap = SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag215_pwd" }.snapshot
        val ntagResult = chipEngine.identify(ntagSnap)
        assertEquals(ChipFamily.NTAG215, ntagResult.chipFamily)
        assertEquals(IdentificationConfidence.CONFIRMED, ntagResult.confidence)
        assertTrue(ntagResult.isConfirmedGenuine)
        assertEquals("NXP Semiconductors", ntagResult.manufacturer)

        val mfcSnap = SimulatedTagProfiles.allProfiles.first { it.id == "sim_mifare_classic" }.snapshot
        val mfcResult = chipEngine.identify(mfcSnap)
        assertEquals(ChipFamily.MIFARE_CLASSIC_1K, mfcResult.chipFamily)
        assertEquals(IdentificationConfidence.PROBABLE, mfcResult.confidence)
        assertFalse(mfcResult.isConfirmedGenuine)
    }

    @Test
    fun `ndef parser decodes text, URI, multi-record, and flags truncated frames`() {
        // Multi-record from open NTAG213 simulation: Text ("Lab Bench 01") + URI ("https://example.org")
        val openSnap = SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_open" }.snapshot
        val ndef = ndefEngine.parseFromSnapshot(openSnap)
        assertTrue(ndef.isPresent)
        assertEquals(2, ndef.records.size)
        assertEquals(NdefRecordKind.TEXT, ndef.records[0].recordKind)
        assertEquals("Lab Bench 01", ndef.records[0].decodedPayload)
        assertEquals("en", ndef.records[0].languageCode)
        assertEquals(NdefRecordKind.URI, ndef.records[1].recordKind)
        assertEquals("https://example.org", ndef.records[1].decodedPayload)
        assertTrue(ndef.validationIssues.isEmpty())

        // Truncated NDEF buffer should produce validation issues instead of crashing
        val (_, issues) = ndefEngine.parseBytes(HexUtils.hexToBytes("D1 01 10 54"))
        assertTrue(issues.isNotEmpty())
    }

    @Test
    fun `memory analysis never fabricates inaccessible pages and computes accurate diffs`() {
        val pwdSnap = SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag215_pwd" }.snapshot
        val pwdChip = chipEngine.identify(pwdSnap)
        val pwdLayout = memoryEngine.analyze(pwdSnap, pwdChip)

        assertEquals(135, pwdLayout.totalPages)
        // Page 20 is behind AUTH0=16 and must remain null / inaccessible
        val page20 = pwdLayout.pages.first { it.index == 20 }
        assertNull(page20.hexBytes)
        assertEquals(MemoryAccessState.PASSWORD_PROTECTED, page20.readState)
        // PWD page 133 must be WRITE_ONLY
        val pwdPage = pwdLayout.pages.first { it.index == 133 }
        assertNull(pwdPage.hexBytes)
        assertEquals(MemoryAccessState.WRITE_ONLY, pwdPage.readState)

        // Compare open vs locked NTAG213 layouts
        val openSnap = SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_open" }.snapshot
        val lockedSnap = SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_locked" }.snapshot
        val openLayout = memoryEngine.analyze(openSnap, chipEngine.identify(openSnap))
        val lockedLayout = memoryEngine.analyze(lockedSnap, chipEngine.identify(lockedSnap))
        val diffs = memoryEngine.compareLayouts(openLayout, lockedLayout)
        assertTrue(diffs.any { it.pageIndex == 2 }) // Static lock bytes differ
        assertTrue(diffs.any { it.pageIndex == 40 }) // Dynamic lock bytes differ
    }

    @Test
    fun `security analyzer and recovery engine classify locked, password-protected, and open tags`() {
        val openReport = diagnosticsEngine.analyzeSnapshot(
            SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_open" }.snapshot
        )
        assertEquals(RecoveryCategory.RECOVERABLE_CONFIGURATION, openReport.recoveryPlan.category)
        assertFalse(openReport.securityAnalysis.permanentLockDetected)

        val lockedReport = diagnosticsEngine.analyzeSnapshot(
            SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_locked" }.snapshot
        )
        assertEquals(RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION, lockedReport.recoveryPlan.category)
        assertTrue(lockedReport.securityAnalysis.permanentLockDetected)

        val pwdReport = diagnosticsEngine.analyzeSnapshot(
            SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag215_pwd" }.snapshot
        )
        assertEquals(RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS, pwdReport.recoveryPlan.category)
        assertEquals(16, pwdReport.securityAnalysis.auth0Page)
        assertEquals(3, pwdReport.securityAnalysis.authLimitAttempts)
        assertEquals(true, pwdReport.securityAnalysis.readProtectionEnabled)
    }

    @Test
    fun `apdu engine classifies status words and blocks destructive INS codes`() {
        val swOk = apduEngine.decodeStatusWord(0x90, 0x00)
        assertTrue(swOk.isSuccess)
        assertEquals("9000", swOk.code)

        val swSec = apduEngine.decodeStatusWord(0x69, 0x82)
        assertFalse(swSec.isSuccess)
        assertTrue(swSec.meaning.contains("Security status", ignoreCase = true))

        val swDesfireMore = apduEngine.decodeStatusWord(0x91, 0xAF)
        assertTrue(swDesfireMore.isSuccess)

        // Safe SELECT command passes validation
        val safeSelect = apduEngine.validateSafeReadOnlyApdu("00 A4 04 00 07 D2 76 00 00 85 01 01 00")
        assertTrue(safeSelect.isSuccess)

        // Destructive UPDATE BINARY (INS 0xD6) and DESFire CHANGE KEY (INS 0xC4) must be blocked
        assertTrue(apduEngine.validateSafeReadOnlyApdu("00 D6 00 00 04 01 02 03 04").isFailure)
        assertTrue(apduEngine.validateSafeReadOnlyApdu("90 C4 00 00 00").isFailure)

        val simResp = apduEngine.simulateDocumentedResponse("DESFire GET_VERSION", "90 60 00 00 00")
        assertTrue(simResp.isSuccess)
        assertNotNull(simResp.getOrNull())
        assertEquals("91AF", simResp.getOrThrow().statusWord.code)
    }
}
