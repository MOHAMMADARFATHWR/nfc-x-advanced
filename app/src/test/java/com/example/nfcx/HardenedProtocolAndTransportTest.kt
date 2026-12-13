package com.example.nfcx

import com.example.nfcx.domain.model.TagOperationOutcome
import com.example.nfcx.hardware.Pn532HsuTransport
import com.example.nfcx.hardware.UsbCcidTransport
import com.example.nfcx.nfc.AndroidNfcTagWriter
import com.example.nfcx.nfc.ApduEngine
import com.example.nfcx.nfc.NfcATransceiver
import com.example.nfcx.nfc.NtagAckValidator
import java.io.IOException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-JVM unit tests covering:
 *  - P0: Strict default-deny APDU allowlist & ISO 7816-4 Case 1-4S length validation
 *  - P0: NTAG21x per-write ACK/NACK checking, CFGLCK pre-check, PWD_AUTH verification & PARTIAL_CONFIGURATION reporting
 *  - P2: USB-IF Smart Card CCID Rev 1.1 framing & response decoding
 *  - P2: NXP PN532 HSU (High-Speed UART) framing, checksum validation & firmware decoding
 */
class HardenedProtocolAndTransportTest {

    private val apduEngine = ApduEngine()
    private val writer = AndroidNfcTagWriter()

    // =========================================================================
    // P0: Strict Default-Deny APDU Allowlist Tests
    // =========================================================================

    @Test
    fun `apdu allowlist permits all documented read-only presets and valid ISO 7816-4 cases`() {
        apduEngine.safeReadOnlyPresets.forEach { preset ->
            val res = apduEngine.validateSafeReadOnlyApdu(preset.hexCommand)
            assertTrue("Preset ${preset.id} should pass allowlist: ${res.exceptionOrNull()?.message}", res.isSuccess)
        }
        // Valid ISO READ RECORD (INS 0xB2, P1=01, P2=0C -> SFI 1 exact record, Le=00)
        assertTrue(apduEngine.validateSafeReadOnlyApdu("00 B2 01 0C 00").isSuccess)
        // Valid ISO GET DATA (CLA 80, INS CA, P1=9F, P2=7F, Le=00)
        assertTrue(apduEngine.validateSafeReadOnlyApdu("80 CA 9F 7F 00").isSuccess)
        // Valid DESFire GET_APPLICATION_IDS (90 6A 00 00 00)
        assertTrue(apduEngine.validateSafeReadOnlyApdu("90 6A 00 00 00").isSuccess)
    }

    @Test
    fun `apdu allowlist rejects unknown CLA INS and destructive commands by default`() {
        // Unknown / authentication / write / key-change INS bytes must ALL fail
        val rejectedCommands = listOf(
            "00 88 00 00 08 01 02 03 04 05 06 07 08 00", // INTERNAL AUTHENTICATE (not allowlisted)
            "80 50 00 00 08 11 22 33 44 55 66 77 88 00", // GlobalPlatform INITIALIZE UPDATE
            "00 D6 00 00 04 DE AD BE EF",                // UPDATE BINARY
            "90 C4 00 00 01 00 00",                      // DESFire CHANGE_KEY
            "90 FC 00 00 00",                            // DESFire FORMAT_PICC
            "FF CA 00 00 00"                             // Non-ISO-DEP PC/SC pseudo-APDU (CLA 0xFF not allowlisted)
        )
        rejectedCommands.forEach { cmd ->
            val res = apduEngine.validateSafeReadOnlyApdu(cmd)
            assertTrue("Command $cmd must be rejected by default-deny allowlist", res.isFailure)
        }
    }

    @Test
    fun `apdu validator rejects invalid P1 P2, mismatched Lc lengths, and extended Lc`() {
        // SELECT with disallowed P1=0x03
        assertTrue(apduEngine.validateSafeReadOnlyApdu("00 A4 03 00 02 E1 03").isFailure)
        // SELECT missing required data
        assertTrue(apduEngine.validateSafeReadOnlyApdu("00 A4 04 00").isFailure)
        // READ BINARY attempting to smuggle payload data
        assertTrue(apduEngine.validateSafeReadOnlyApdu("00 B0 00 00 02 AA BB").isFailure)
        // Mismatched Lc (Lc=07 but only 3 data bytes)
        assertTrue(apduEngine.validateSafeReadOnlyApdu("00 A4 04 00 07 D2 76 00").isFailure)
        // Extended-length APDU (Lc=00 with trailing bytes)
        assertTrue(apduEngine.validateSafeReadOnlyApdu("00 A4 04 00 00 00 02 E1 03").isFailure)
    }

    // =========================================================================
    // P0: NTAG21x Per-Write ACK/NACK & Partial-State Verification Tests
    // =========================================================================

    @Test
    fun `ntag ack validator distinguishes ACK from NACK error nibbles`() {
        assertEquals(NtagAckValidator.WriteAckResult.Ack, NtagAckValidator.evaluateWriteResponse(byteArrayOf(0x0A)))
        assertEquals(NtagAckValidator.WriteAckResult.Ack, NtagAckValidator.evaluateWriteResponse(ByteArray(0)))

        val nackLock = NtagAckValidator.evaluateWriteResponse(byteArrayOf(0x05))
        assertTrue(nackLock is NtagAckValidator.WriteAckResult.Nack)
        assertTrue((nackLock as NtagAckValidator.WriteAckResult.Nack).reason.contains("EEPROM"))

        val nackCrc = NtagAckValidator.evaluateWriteResponse(byteArrayOf(0x01))
        assertTrue(nackCrc is NtagAckValidator.WriteAckResult.Nack)
    }

    @Test
    fun `ntag password config completes and verifies CFG0 AUTH0, CFG1 PROT, and PWD_AUTH PACK`() {
        val pages = mutableMapOf(
            41 to byteArrayOf(0x04, 0x00, 0x00, 0xFF.toByte()), // CFG0 (AUTH0=0xFF)
            42 to byteArrayOf(0x00, 0x05, 0x00, 0x00),          // CFG1 (PROT=0, CFGLCK=0)
            43 to byteArrayOf(0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()),
            44 to byteArrayOf(0x00, 0x00, 0x00, 0x00)
        )
        var authenticated = false
        val transceiver = NfcATransceiver { cmd ->
            when (cmd[0].toInt() and 0xFF) {
                0x60 -> byteArrayOf(0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x0F, 0x03) // NTAG213
                0x30 -> {
                    val start = cmd[1].toInt() and 0xFF
                    val protEnabled = (pages[42]!![0].toInt() and 0x80) != 0
                    val auth0 = pages[41]!![3].toInt() and 0xFF
                    if (protEnabled && start >= auth0 && !authenticated) {
                        throw IOException("Protected page requires PWD_AUTH")
                    }
                    pages[start]!! + pages[start + 1]!! + byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0)
                }
                0xA2 -> {
                    val page = cmd[1].toInt() and 0xFF
                    pages[page] = cmd.copyOfRange(2, 6)
                    byteArrayOf(0x0A) // Explicit ACK
                }
                0x1B -> {
                    val sentPwd = cmd.copyOfRange(1, 5)
                    if (sentPwd.contentEquals(pages[43])) {
                        authenticated = true
                        pages[44]!!.copyOfRange(0, 2) // Return 2-byte PACK
                    } else {
                        byteArrayOf(0x04) // Auth failure NACK
                    }
                }
                else -> byteArrayOf(0x00)
            }
        }

        val result = writer.configureNtagPasswordWithTransceiver(
            transceiver = transceiver,
            passwordHex4Bytes = "A1B2C3D4",
            packHex2Bytes = "504B",
            auth0Page = 16,
            protectReads = true
        )

        assertTrue(result.success)
        assertEquals(TagOperationOutcome.COMPLETE_SUCCESS, result.outcome)
        assertTrue(authenticated)
        assertEquals(16, pages[41]!![3].toInt() and 0xFF)
        assertEquals(0x80, pages[42]!![0].toInt() and 0x80)
        // Verify PWD/PACK never appear in summaries or messages
        assertFalse(result.message.contains("A1B2C3D4"))
        assertFalse(result.postVerificationSummary.contains("A1B2C3D4"))
    }

    @Test
    fun `ntag password config aborts before writing if CFGLCK is set`() {
        var writeCount = 0
        val transceiver = NfcATransceiver { cmd ->
            when (cmd[0].toInt() and 0xFF) {
                0x60 -> byteArrayOf(0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x0F, 0x03)
                0x30 -> byteArrayOf(0x04, 0x00, 0x00, 0xFF.toByte(), 0x40, 0x05, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0) // CFGLCK=1
                0xA2 -> {
                    writeCount++
                    byteArrayOf(0x0A)
                }
                else -> byteArrayOf(0x00)
            }
        }

        val result = writer.configureNtagPasswordWithTransceiver(
            transceiver = transceiver,
            passwordHex4Bytes = "11223344",
            packHex2Bytes = "CAFE",
            auth0Page = 16,
            protectReads = false
        )

        assertFalse(result.success)
        assertEquals(TagOperationOutcome.ABORTED_BEFORE_WRITE, result.outcome)
        assertEquals(0, writeCount)
    }

    @Test
    fun `ntag password config stops immediately on NACK and reports PARTIAL_CONFIGURATION`() {
        val writtenPages = mutableListOf<Int>()
        val transceiver = NfcATransceiver { cmd ->
            when (cmd[0].toInt() and 0xFF) {
                0x60 -> byteArrayOf(0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x0F, 0x03) // NTAG213
                0x30 -> byteArrayOf(0x04, 0x00, 0x00, 0xFF.toByte(), 0x00, 0x05, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0)
                0xA2 -> {
                    val page = cmd[1].toInt() and 0xFF
                    writtenPages += page
                    // Succeed on PWD (43), reject PACK (44) with NACK 0x05
                    if (page == 44) byteArrayOf(0x05) else byteArrayOf(0x0A)
                }
                else -> byteArrayOf(0x00)
            }
        }

        val result = writer.configureNtagPasswordWithTransceiver(
            transceiver = transceiver,
            passwordHex4Bytes = "11223344",
            packHex2Bytes = "504B",
            auth0Page = 16,
            protectReads = false
        )

        assertFalse(result.success)
        assertEquals(TagOperationOutcome.PARTIAL_CONFIGURATION, result.outcome)
        // Must have stopped immediately after page 44 NACK — never attempted CFG1 (42) or CFG0 (41)!
        assertEquals(listOf(43, 44), writtenPages)
        assertNotNull(result.failedStep)
        assertTrue(result.failedStep!!.contains("PACK"))
    }

    // =========================================================================
    // P2: USB-IF Smart Card CCID Rev 1.1 Transport Tests
    // =========================================================================

    @Test
    fun `usb ccid transport builds valid 10-byte headers and parses DataBlock responses`() {
        val slotReq = UsbCcidTransport.buildGetSlotStatusFrame(slot = 0, sequence = 7)
        assertEquals(10, slotReq.size)
        assertEquals(0x65, slotReq[0].toInt() and 0xFF)
        assertEquals(7, slotReq[6].toInt() and 0xFF)

        val apdu = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, 0x00)
        val xfrReq = UsbCcidTransport.buildXfrBlockFrame(apdu, slot = 0, sequence = 9)
        assertEquals(15, xfrReq.size)
        assertEquals(0x6F, xfrReq[0].toInt() and 0xFF)
        assertEquals(5, xfrReq[1].toInt() and 0xFF) // dwLength LE
        assertArrayEquals(apdu, xfrReq.copyOfRange(10, 15))

        // RDR_to_PC_DataBlock (0x80), dwLength=4, slot=0, seq=9, status=0x00 (ICC active, OK), payload=3B 8F 80 01
        val rawResp = byteArrayOf(
            0x80.toByte(), 0x04, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00,
            0x3B, 0x8F.toByte(), 0x80.toByte(), 0x01
        )
        val parsed = UsbCcidTransport.parseResponseFrame(rawResp, expectedSequence = 9).getOrThrow()
        assertTrue(parsed.isSuccess)
        assertEquals(0, parsed.iccStatus)
        assertEquals(4, parsed.payload.size)

        // Sequence mismatch must fail cleanly
        assertTrue(UsbCcidTransport.parseResponseFrame(rawResp, expectedSequence = 10).isFailure)
    }

    // =========================================================================
    // P2: NXP PN532 HSU Serial Framing Tests
    // =========================================================================

    @Test
    fun `pn532 hsu transport builds valid checksummed frames and parses firmware version`() {
        val fwReq = Pn532HsuTransport.buildGetFirmwareVersionFrame()
        // Expected: 00 00 FF 02 FE D4 02 2A 00
        assertArrayEquals(
            byteArrayOf(0x00, 0x00, 0xFF.toByte(), 0x02, 0xFE.toByte(), 0xD4.toByte(), 0x02, 0x2A, 0x00),
            fwReq
        )

        // Simulated PN532 ACK + GetFirmwareVersion response (IC=0x32, Ver=1, Rev=6, Support=0x07)
        // Sum(D5 + 03 + 32 + 01 + 06 + 07) = 0x118 -> DCS = (0 - 0x118) & 0xFF = 0xE8
        val rawReply = Pn532HsuTransport.ACK_FRAME + byteArrayOf(
            0x00, 0x00, 0xFF.toByte(), 0x06, 0xFA.toByte(),
            0xD5.toByte(), 0x03, 0x32, 0x01, 0x06, 0x07,
            0xE8.toByte(), 0x00
        )
        assertTrue(Pn532HsuTransport.containsAckFrame(rawReply))
        val frame = Pn532HsuTransport.parseResponseFrame(rawReply).getOrThrow()
        val fwInfo = Pn532HsuTransport.parseFirmwareVersion(frame).getOrThrow()
        assertEquals(0x32, fwInfo.icByte)
        assertEquals(1, fwInfo.versionMajor)
        assertEquals(6, fwInfo.versionMinor)
        assertTrue(fwInfo.supportsIso14443A && fwInfo.supportsIso14443B && fwInfo.supportsIso18092)
        assertTrue(fwInfo.toSummaryString().contains("v1.6"))

        // Corrupted DCS checksum must be rejected
        val corrupted = rawReply.copyOf().apply { this[size - 2] = 0x00 }
        assertTrue(Pn532HsuTransport.parseResponseFrame(corrupted).isFailure)
    }
}
