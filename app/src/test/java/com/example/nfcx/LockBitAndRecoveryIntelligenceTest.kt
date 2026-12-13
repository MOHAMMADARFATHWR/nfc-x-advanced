package com.example.nfcx

import com.example.nfcx.domain.detection.ChipProfileRegistry
import com.example.nfcx.domain.engine.DiagnosticsEngine
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.CapabilityVerdict
import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.ConfigLockState
import com.example.nfcx.domain.model.MemoryAccessState
import com.example.nfcx.domain.model.NdefWriteCapabilityState
import com.example.nfcx.domain.model.NfcTechnology
import com.example.nfcx.domain.model.OtpMemoryLockState
import com.example.nfcx.domain.model.RawTagSnapshot
import com.example.nfcx.domain.model.RecoveryCategory
import com.example.nfcx.domain.security.LockBitDecoder
import com.example.nfcx.nfc.SimulatedTagProfiles
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-JVM verification suite for:
 *  - Datasheet-accurate bit-level lock decoding (NTAG213/215/216, RFU byte exclusion, BL_* separation)
 *  - Separation of NDEF read-only reporting from proven OTP hardware locking
 *  - Page-accurate MemoryAnalysisEngine lock propagation
 *  - Read-Only Recovery Intelligence & Capability Matrix verdicts
 */
class LockBitAndRecoveryIntelligenceTest {

    private val diagnosticsEngine = DiagnosticsEngine()

    @Test
    fun `NTAG213 non-zero RFU and factory bytes in Page 40 never trigger false OTP locks`() {
        // Page 40: D0=0xC0 (b6-b7 RFU), D1=0xF8 (b3-b7 RFU), D2=0xBD (factory RFU byte), byte3=0x00
        val decoded = LockBitDecoder.decodeType2Locks(
            family = ChipFamily.NTAG213,
            page2Bytes = HexUtils.hexToBytes("F2 48 00 00"),
            dynamicLockBytes = HexUtils.hexToBytes("C0 F8 BD 00")
        )

        assertFalse(decoded.hasAnyVerifiedOtpLock)
        assertFalse(decoded.ccLocked)
        assertEquals(0, decoded.lockedUserPagesCount)
        assertTrue(decoded.lockedRanges.isEmpty())
        assertTrue(decoded.blockLockControls.isEmpty())
        assertTrue(decoded.reservedBitsNotes.any { it.contains("0xBD", ignoreCase = true) })
        assertTrue(decoded.reservedBitsNotes.size >= 3)
    }

    @Test
    fun `Page 2 block-lock control bits BL_CC BL_4_9 BL_10_15 do not falsely lock user memory pages`() {
        // L0 = 0x07 -> b0=BL_CC, b1=BL_4_9, b2=BL_10_15; zero user page locks set
        val decoded = LockBitDecoder.decodeType2Locks(
            family = ChipFamily.NTAG213,
            page2Bytes = HexUtils.hexToBytes("E1 48 07 00"),
            dynamicLockBytes = HexUtils.hexToBytes("00 00 BD 00")
        )

        assertFalse(decoded.hasAnyVerifiedOtpLock)
        assertEquals(0, decoded.lockedUserPagesCount)
        assertEquals(3, decoded.blockLockControls.size)
        assertTrue(decoded.blockLockControls.any { it.startsWith("BL_CC") })
        assertTrue(decoded.blockLockControls.any { it.startsWith("BL_4_9") })
        assertTrue(decoded.blockLockControls.any { it.startsWith("BL_10_15") })
    }

    @Test
    fun `NTAG213 granular dynamic lock D0 bit 0 locks only pages 16 to 19 and leaves page 20 writable`() {
        val baseSnapshot = SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_open" }.snapshot
        val modifiedPages = baseSnapshot.readablePages.toMutableMap().apply {
            this[2] = "E1 48 00 00"
            // D0=0x01 -> locks ONLY pages 16..19; D2=0xBD factory RFU
            this[40] = "01 00 BD 00"
        }
        val report = diagnosticsEngine.analyzeSnapshot(baseSnapshot.copy(readablePages = modifiedPages))

        val decoded = report.securityAnalysis.decodedLockState
        assertNotNull(decoded)
        assertEquals(OtpMemoryLockState.PARTIAL_OTP_LOCK, report.securityAnalysis.otpMemoryLockState)
        assertEquals(4, decoded!!.lockedUserPagesCount)
        assertTrue(decoded.isPageOtpLocked(16))
        assertTrue(decoded.isPageOtpLocked(19))
        assertFalse(decoded.isPageOtpLocked(20))
        assertFalse(decoded.isPageOtpLocked(4))

        // Verify MemoryAnalysisEngine propagates exact range rather than all pages 16..39
        val page16 = report.memoryLayout.pages.first { it.index == 16 }
        val page19 = report.memoryLayout.pages.first { it.index == 19 }
        val page20 = report.memoryLayout.pages.first { it.index == 20 }
        assertEquals(MemoryAccessState.PERMANENTLY_LOCKED, page16.writeState)
        assertEquals(MemoryAccessState.PERMANENTLY_LOCKED, page19.writeState)
        assertEquals(MemoryAccessState.WRITABLE, page20.writeState)
    }

    @Test
    fun `NTAG215 and NTAG216 dynamic lock bitfields map exact 16-page groups and block-lock controls`() {
        // NTAG215: D0 = 0x05 -> b0 (16..31) + b2 (48..63) = 32 user pages locked; 32..47 unlocked
        val ntag215 = LockBitDecoder.decodeType2Locks(
            family = ChipFamily.NTAG215,
            page2Bytes = HexUtils.hexToBytes("B4 48 00 00"),
            dynamicLockBytes = HexUtils.hexToBytes("05 01 00 00")
        )
        assertEquals(32, ntag215.lockedUserPagesCount)
        assertTrue(ntag215.isPageOtpLocked(16))
        assertTrue(ntag215.isPageOtpLocked(31))
        assertFalse(ntag215.isPageOtpLocked(32))
        assertFalse(ntag215.isPageOtpLocked(47))
        assertTrue(ntag215.isPageOtpLocked(48))
        assertTrue(ntag215.isPageOtpLocked(63))
        assertEquals(1, ntag215.blockLockControls.size)
        assertTrue(ntag215.blockLockControls.first().startsWith("BL_16_47"))

        // NTAG216: D0=0x00, D1=0x20 (b5 -> 224..225 = 2 pages), D2=0x01 (BL_16_47 only)
        val ntag216 = LockBitDecoder.decodeType2Locks(
            family = ChipFamily.NTAG216,
            page2Bytes = HexUtils.hexToBytes("00 48 00 00"),
            dynamicLockBytes = HexUtils.hexToBytes("00 20 01 00")
        )
        assertEquals(2, ntag216.lockedUserPagesCount)
        assertTrue(ntag216.isPageOtpLocked(224))
        assertTrue(ntag216.isPageOtpLocked(225))
        assertFalse(ntag216.isPageOtpLocked(223))
        assertEquals(1, ntag216.blockLockControls.size)
        assertTrue(ntag216.blockLockControls.first().startsWith("BL_16_47"))
    }

    @Test
    fun `NDEF read-only with clear OTP lock bytes does not falsely claim permanent hardware lock`() {
        val baseSnapshot = SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_open" }.snapshot
        val readOnlyButClearOtp = baseSnapshot.copy(
            ndefIsWritable = false,
            readablePages = baseSnapshot.readablePages.toMutableMap().apply {
                this[2] = "E1 48 00 00"
                this[3] = "E1 10 12 0F" // CC Byte 3 = 0x0F (NDEF read-only flag without OTP fuses)
                this[40] = "00 00 BD 00" // Clear dynamic locks + RFU 0xBD
                this[41] = "04 00 00 FF" // AUTH0 = 0xFF (no password)
                this[42] = "00 05 00 00" // CFGLCK = 0
            }
        )

        val report = diagnosticsEngine.analyzeSnapshot(readOnlyButClearOtp)
        val sec = report.securityAnalysis
        val rec = report.recoveryPlan

        assertEquals(NdefWriteCapabilityState.NDEF_READ_ONLY, sec.ndefWriteState)
        assertEquals(OtpMemoryLockState.NONE, sec.otpMemoryLockState)
        assertEquals(ConfigLockState.UNLOCKED, sec.configLockState)
        assertFalse("ndefIsWritable=false alone must never set permanentLockDetected=true", sec.permanentLockDetected)
        assertTrue(sec.findings.any { it.id == "NDEF_READ_ONLY_SEPARATE" })
        assertEquals(RecoveryCategory.UNKNOWN_SECURITY_STATUS, rec.category)
    }

    @Test
    fun `missing dynamic lock page reports UNKNOWN otpMemoryLockState rather than NONE`() {
        val baseSnapshot = SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_open" }.snapshot
        val missingDynLock = baseSnapshot.copy(
            readablePages = baseSnapshot.readablePages - 40,
            unreadablePages = setOf(40, 43, 44)
        )

        val report = diagnosticsEngine.analyzeSnapshot(missingDynLock)
        assertEquals(OtpMemoryLockState.UNKNOWN, report.securityAnalysis.otpMemoryLockState)
        assertFalse(report.securityAnalysis.permanentLockDetected)
    }

    @Test
    fun `Read-Only Recovery Intelligence produces accurate capability matrix across tag postures`() {
        // 1. Fully OTP-locked NTAG213
        val lockedReport = diagnosticsEngine.analyzeSnapshot(
            SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_locked" }.snapshot
        )
        assertEquals(OtpMemoryLockState.FULL_OTP_LOCK, lockedReport.securityAnalysis.otpMemoryLockState)
        assertEquals(ConfigLockState.PERMANENTLY_LOCKED, lockedReport.securityAnalysis.configLockState)
        assertEquals(RecoveryCategory.IRREVERSIBLE_HARDWARE_CONFIGURATION, lockedReport.recoveryPlan.category)
        assertEquals(false, lockedReport.recoveryPlan.canModifyWithCredentials)
        assertTrue(lockedReport.recoveryPlan.readableUserBytesEstimate > 0)
        assertTrue(lockedReport.recoveryPlan.recommendedReplacementChip.contains("NTAG213"))
        assertEquals(
            CapabilityVerdict.IMPOSSIBLE_PERMANENT,
            lockedReport.recoveryPlan.capabilityMatrix.first { it.capability.contains("Rewrite") }.verdict
        )
        assertEquals(
            CapabilityVerdict.POSSIBLE,
            lockedReport.recoveryPlan.capabilityMatrix.first { it.capability.contains("Export") }.verdict
        )

        // 2. Password-protected NTAG215 with CFGLCK=0
        val pwdReport = diagnosticsEngine.analyzeSnapshot(
            SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag215_pwd" }.snapshot
        )
        assertEquals(OtpMemoryLockState.NONE, pwdReport.securityAnalysis.otpMemoryLockState)
        assertEquals(ConfigLockState.UNLOCKED, pwdReport.securityAnalysis.configLockState)
        assertEquals(RecoveryCategory.CREDENTIAL_DEPENDENT_ACCESS, pwdReport.recoveryPlan.category)
        assertEquals(true, pwdReport.recoveryPlan.canModifyWithCredentials)
        assertEquals(
            CapabilityVerdict.REQUIRES_CREDENTIALS,
            pwdReport.recoveryPlan.capabilityMatrix.first { it.capability.contains("Modify Config") }.verdict
        )

        // 3. Open programmable NTAG213
        val openReport = diagnosticsEngine.analyzeSnapshot(
            SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_open" }.snapshot
        )
        assertEquals(OtpMemoryLockState.NONE, openReport.securityAnalysis.otpMemoryLockState)
        assertEquals(RecoveryCategory.RECOVERABLE_CONFIGURATION, openReport.recoveryPlan.category)
        assertEquals(true, openReport.recoveryPlan.canModifyWithCredentials)
        assertEquals(
            CapabilityVerdict.POSSIBLE,
            openReport.recoveryPlan.capabilityMatrix.first { it.capability.contains("Rewrite") }.verdict
        )
    }

    @Test
    fun `ChipProfileRegistry exposes accurate datasheet geometry and permanent lock warnings`() {
        val ntag213 = ChipProfileRegistry.profileFor(ChipFamily.NTAG213)
        assertEquals(45, ntag213.totalPages)
        assertEquals(40, ntag213.dynamicLockPage)
        assertEquals(41, ntag213.cfg0Page)
        assertEquals(42, ntag213.cfg1Page)
        assertEquals(43, ntag213.pwdPage)
        assertEquals(36, ntag213.userMemoryPageCount)
        assertTrue(ntag213.permanentLockAffectedRegions.isNotEmpty())

        val ntag216 = ChipProfileRegistry.profileFor(ChipFamily.NTAG216)
        assertEquals(231, ntag216.totalPages)
        assertEquals(226, ntag216.dynamicLockPage)
        assertEquals(229, ntag216.pwdPage)
    }
}
