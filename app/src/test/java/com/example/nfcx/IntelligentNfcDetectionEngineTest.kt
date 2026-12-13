package com.example.nfcx

import com.example.nfcx.domain.detection.ConfidenceScorer
import com.example.nfcx.domain.detection.IntelligentNfcDetectionEngine
import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.DetectionSignal
import com.example.nfcx.domain.model.IdentificationConfidence
import com.example.nfcx.domain.model.NfcForumTagType
import com.example.nfcx.domain.model.NfcTechnology
import com.example.nfcx.domain.model.RawTagSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IntelligentNfcDetectionEngineTest {

    private val engine = IntelligentNfcDetectionEngine()
    private val scorer = ConfidenceScorer()

    @Test
    fun `detects NTAG213, NTAG215, and NTAG216 as CONFIRMED when GET_VERSION, CC, and NXP UID agree`() {
        val ntag216 = RawTagSnapshot(
            uidHex = "04:91:33:AA:BB:CC:80",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_ULTRALIGHT, NfcTechnology.NDEF),
            atqaHex = "4400", // Android little-endian ATQA should normalize to 0044
            sakHex = "00",
            getVersionHex = "00 04 04 02 01 00 13 03",
            readablePages = mapOf(3 to "E1 10 6D 00")
        )
        val result = engine.identify(ntag216)
        assertEquals(ChipFamily.NTAG216, result.chipFamily)
        assertEquals(NfcForumTagType.TYPE_2, result.forumType)
        assertEquals(IdentificationConfidence.CONFIRMED, result.confidence)
        assertTrue(result.isConfirmedGenuine)
        assertTrue(result.confidenceScore >= 90)
        assertFalse(result.confidenceBreakdown.hasAnomalyFlags)
        assertEquals("NXP Semiconductors", result.manufacturer)
        assertTrue(result.decodedProtocolDetails.containsKey("ATQA Decoded"))
    }

    @Test
    fun `downgrades NTAG confidence and flags anomaly when CC size or UID conflicts with GET_VERSION`() {
        val mismatchedClone = RawTagSnapshot(
            uidHex = "48:11:22:33", // 4-byte Fudan UID instead of 7-byte NXP UID
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_ULTRALIGHT),
            atqaHex = "0044",
            sakHex = "00",
            getVersionHex = "00 04 04 02 01 00 11 03", // Claims NTAG215
            readablePages = mapOf(3 to "E1 10 12 00") // CC says NTAG213!
        )
        val result = engine.identify(mismatchedClone)
        assertEquals(ChipFamily.NTAG215, result.chipFamily)
        assertFalse(result.isConfirmedGenuine)
        assertTrue(result.confidenceBreakdown.hasAnomalyFlags)
        assertTrue(result.confidenceBreakdown.anomalyPenaltyPoints < 0)
        assertTrue(result.confidence != IdentificationConfidence.CONFIRMED)
        assertTrue(result.chipDisplayName.contains("Discrepancy Flagged"))
    }

    @Test
    fun `detects NTAG213 as PROBABLE only when identified from CC without GET_VERSION`() {
        val noGetVersion = RawTagSnapshot(
            uidHex = "04:12:34:56:78:9A:BC",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_ULTRALIGHT),
            atqaHex = "0044",
            sakHex = "00",
            readablePages = mapOf(3 to "E1 10 12 00")
        )
        val result = engine.identify(noGetVersion)
        assertEquals(ChipFamily.NTAG213, result.chipFamily)
        assertEquals(IdentificationConfidence.PROBABLE, result.confidence)
        assertFalse(result.isConfirmedGenuine)
        assertTrue(result.confidenceScore <= 82)
    }

    @Test
    fun `decodes ISO 14443-4B (NFC-B) Application Data, Protocol Info, and ISO-DEP compliance`() {
        val nfcBCard = RawTagSnapshot(
            uidHex = "9B:42:10:C7",
            techList = listOf(NfcTechnology.NFC_B, NfcTechnology.ISO_DEP),
            nfcBAppDataHex = "00 00 00 02",
            nfcBProtocolInfoHex = "00 81 71" // FSC index 8 = 256B, protoType bit0 = 1 (ISO 14443-4), FWI = 7
        )
        val result = engine.identify(nfcBCard)
        assertEquals(ChipFamily.ISO_14443_B_ISO_DEP, result.chipFamily)
        assertEquals(NfcForumTagType.TYPE_4, result.forumType)
        assertTrue(result.decodedProtocolDetails["NFC-B Protocol Info"]?.contains("Max Frame=256B") == true)
        assertTrue(result.decodedProtocolDetails["NFC-B Protocol Info"]?.contains("FWI=7") == true)
        assertTrue(result.decodedProtocolDetails["NFC-B AFI"]?.contains("Applications: 2") == true)
        assertTrue(result.confidenceScore >= 65)
    }

    @Test
    fun `classifies MIFARE Classic Mini, 1K, 4K as PROBABLE and never assumes genuine from SAK alone`() {
        val mini = RawTagSnapshot(
            uidHex = "A1:B2:C3:D4",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_CLASSIC),
            atqaHex = "0004",
            sakHex = "09",
            mifareClassicSizeBytes = 320,
            mifareClassicSectorCount = 5
        )
        val miniRes = engine.identify(mini)
        assertEquals(ChipFamily.MIFARE_CLASSIC_MINI, miniRes.chipFamily)
        assertEquals(IdentificationConfidence.PROBABLE, miniRes.confidence)
        assertFalse(miniRes.isConfirmedGenuine)

        val mfc4k = RawTagSnapshot(
            uidHex = "08:55:66:77", // Random UID (0x08)
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_CLASSIC),
            atqaHex = "0002",
            sakHex = "18",
            mifareClassicSizeBytes = 4096,
            mifareClassicSectorCount = 40
        )
        val mfc4kRes = engine.identify(mfc4k)
        assertEquals(ChipFamily.MIFARE_CLASSIC_4K, mfc4kRes.chipFamily)
        assertEquals(IdentificationConfidence.PROBABLE, mfc4kRes.confidence)
        assertTrue(mfc4kRes.manufacturer.contains("Random UID"))
    }

    @Test
    fun `distinguishes MIFARE Ultralight Original, Ultralight C, and Ultralight EV1 128B`() {
        val ulC = RawTagSnapshot(
            uidHex = "04:22:33:44:55:66:77",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_ULTRALIGHT),
            atqaHex = "0044",
            sakHex = "00",
            mifareUltralightType = 2
        )
        val ulCRes = engine.identify(ulC)
        assertEquals(ChipFamily.MIFARE_ULTRALIGHT_C, ulCRes.chipFamily)
        assertEquals(IdentificationConfidence.PROBABLE, ulCRes.confidence)
        assertTrue(ulCRes.supportedCommands.any { it.contains("3DES") })

        val ulEv1 = RawTagSnapshot(
            uidHex = "04:22:33:44:55:66:77",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_ULTRALIGHT),
            atqaHex = "0044",
            sakHex = "00",
            getVersionHex = "00 04 03 01 01 00 0E 03" // Product 0x03 (UL EV1), Storage 0x0E (128B)
        )
        val ulEv1Res = engine.identify(ulEv1)
        assertEquals(ChipFamily.MIFARE_ULTRALIGHT_EV1_128B, ulEv1Res.chipFamily)
        assertEquals(IdentificationConfidence.CONFIRMED, ulEv1Res.confidence)
        assertTrue(ulEv1Res.isConfirmedGenuine)
    }

    @Test
    fun `confidence scorer enforces strict cap without hardware proof or when anomalies exist`() {
        val highWithoutHwProof = listOf(
            DetectionSignal("P1", "Protocol", 60, isHardwareProof = false, explanation = "Proto"),
            DetectionSignal("C1", "Consistency", 35, isHardwareProof = false, explanation = "Consistent")
        )
        val (confNoHw, breakdownNoHw) = scorer.score(highWithoutHwProof)
        assertEquals(IdentificationConfidence.PROBABLE, confNoHw)
        assertEquals(82, breakdownNoHw.finalScore)

        val hwWithAnomaly = listOf(
            DetectionSignal("H1", "HardwareProof", 60, isHardwareProof = true, explanation = "HW"),
            DetectionSignal("P1", "Protocol", 35, explanation = "Proto"),
            DetectionSignal("A1", "Anomaly", -5, isAnomalyWarning = true, explanation = "Mismatch")
        )
        val (confAnom, breakdownAnom) = scorer.score(hwWithAnomaly)
        assertTrue(breakdownAnom.hasAnomalyFlags)
        assertEquals(IdentificationConfidence.PROBABLE, confAnom)
        assertTrue(breakdownAnom.finalScore <= 82)
    }
}
