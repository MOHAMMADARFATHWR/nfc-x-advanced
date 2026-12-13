package com.example.nfcx.domain.security

import com.example.nfcx.domain.detection.ChipProfileRegistry
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.DecodedLockRange
import com.example.nfcx.domain.model.DecodedLockState

/**
 * Datasheet-exact bit-level lock decoder for NFC Forum Type 2 chips
 * (NTAG213, NTAG215, NTAG216, MIFARE Ultralight, Ultralight C, Ultralight EV1).
 *
 * Explicitly separates:
 *  1. Actual OTP memory page locks (L_CC, Pages 4–15, chip-specific dynamic page ranges)
 *  2. Block-locking control bits (BL_*) which freeze lock bits themselves rather than locking user pages
 *  3. RFU / reserved / factory bytes (e.g. NTAG213 Page 40 Byte 2 = 0xBD) which are NOT locks
 */
object LockBitDecoder {

    fun decodeType2Locks(
        family: ChipFamily,
        page2Bytes: ByteArray?,
        dynamicLockBytes: ByteArray?
    ): DecodedLockState {
        val profile = ChipProfileRegistry.profileFor(family)
        val lockedRanges = mutableListOf<DecodedLockRange>()
        val blockLockControls = mutableListOf<String>()
        val reservedNotes = mutableListOf<String>()

        var ccLocked = false
        val staticInspected = page2Bytes != null && page2Bytes.size >= 4
        val rawStaticHex = if (staticInspected) {
            HexUtils.bytesToHex(byteArrayOf(page2Bytes!![2], page2Bytes[3]))
        } else null

        // 1. Decode Page 2 Static Lock Bytes (L0 = byte 2, L1 = byte 3) per NXP Type 2 specification
        if (staticInspected) {
            val l0 = page2Bytes!![2].toInt() and 0xFF
            val l1 = page2Bytes[3].toInt() and 0xFF

            // L0 bits 0..2 are Block-Lock controls (prevent changing lock bits, NOT user memory locks)
            if ((l0 and 0x01) != 0) blockLockControls += "BL_CC (Page 2 L0.b0: freezes CC lock bit)"
            if ((l0 and 0x02) != 0) blockLockControls += "BL_4_9 (Page 2 L0.b1: freezes lock bits for Pages 4–9)"
            if ((l0 and 0x04) != 0) blockLockControls += "BL_10_15 (Page 2 L0.b2: freezes lock bits for Pages 10–15)"

            // L0 bit 3 locks Page 3 (Capability Container)
            if ((l0 and 0x08) != 0) ccLocked = true

            // L0 bits 4..7 lock individual Pages 4..7
            for (bit in 4..7) {
                if ((l0 and (1 shl bit)) != 0) {
                    lockedRanges += DecodedLockRange(
                        startPage = bit,
                        endPage = bit,
                        source = "Static Lock (Page 2 L0.b$bit)",
                        bitLabel = "L_P$bit"
                    )
                }
            }

            // L1 bits 0..7 lock individual Pages 8..15
            for (bit in 0..7) {
                if ((l1 and (1 shl bit)) != 0) {
                    val page = 8 + bit
                    lockedRanges += DecodedLockRange(
                        startPage = page,
                        endPage = page,
                        source = "Static Lock (Page 2 L1.b$bit)",
                        bitLabel = "L_P$page"
                    )
                }
            }
        }

        // 2. Decode Dynamic Lock Bytes using the exact datasheet bit-map for each chip family
        val dynInspected = dynamicLockBytes != null && dynamicLockBytes.size >= 3
        val rawDynHex = if (dynInspected) {
            HexUtils.bytesToHex(byteArrayOf(dynamicLockBytes!![0], dynamicLockBytes[1], dynamicLockBytes[2]))
        } else null

        if (dynInspected) {
            val d0 = dynamicLockBytes!![0].toInt() and 0xFF
            val d1 = dynamicLockBytes[1].toInt() and 0xFF
            val d2 = dynamicLockBytes[2].toInt() and 0xFF

            when (family) {
                ChipFamily.NTAG213 -> decodeNtag213DynamicLocks(d0, d1, d2, lockedRanges, blockLockControls, reservedNotes)
                ChipFamily.NTAG215 -> decodeNtag215DynamicLocks(d0, d1, d2, lockedRanges, blockLockControls, reservedNotes)
                ChipFamily.NTAG216 -> decodeNtag216DynamicLocks(d0, d1, d2, lockedRanges, blockLockControls, reservedNotes)
                ChipFamily.MIFARE_ULTRALIGHT_C -> decodeUltralightCDynamicLocks(d0, d1, d2, lockedRanges, blockLockControls, reservedNotes)
                ChipFamily.MIFARE_ULTRALIGHT_EV1_128B -> decodeUltralightEv1DynamicLocks(d0, d1, d2, lockedRanges, blockLockControls, reservedNotes)
                else -> Unit
            }
        }

        val userStart = profile.userStartPage ?: 4
        val userEnd = profile.userEndPage ?: 15
        val lockedUserPageSet = mutableSetOf<Int>()
        for (p in userStart..userEnd) {
            if (lockedRanges.any { it.containsPage(p) }) {
                lockedUserPageSet += p
            }
        }

        return DecodedLockState(
            staticLockInspected = staticInspected,
            dynamicLockInspected = dynInspected,
            ccLocked = ccLocked,
            lockedRanges = lockedRanges,
            lockedUserPagesCount = lockedUserPageSet.size,
            totalUserPagesCount = profile.userMemoryPageCount,
            blockLockControls = blockLockControls,
            reservedBitsNotes = reservedNotes,
            rawStaticLockHex = rawStaticHex,
            rawDynamicLockHex = rawDynHex
        )
    }

    /**
     * NXP NTAG213 Datasheet Section 8.5.3 (Page 40):
     * - D0 b0..b5: 4-page locks for 16–19, 20–23, 24–27, 28–31, 32–35, 36–39; b6..b7 RFU
     * - D1 b0..b2: Block-Lock controls BL_16_23, BL_24_31, BL_32_39; b3..b7 RFU
     * - D2 b0..b7: RFU (commonly factory-programmed 0xBD or 0x00 — NEVER an active page lock!)
     */
    private fun decodeNtag213DynamicLocks(
        d0: Int,
        d1: Int,
        d2: Int,
        lockedRanges: MutableList<DecodedLockRange>,
        blockLockControls: MutableList<String>,
        reservedNotes: MutableList<String>
    ) {
        val pageGroups = listOf(
            0 to (16 to 19),
            1 to (20 to 23),
            2 to (24 to 27),
            3 to (28 to 31),
            4 to (32 to 35),
            5 to (36 to 39)
        )
        pageGroups.forEach { (bit, range) ->
            if ((d0 and (1 shl bit)) != 0) {
                lockedRanges += DecodedLockRange(
                    startPage = range.first,
                    endPage = range.second,
                    source = "NTAG213 Dynamic Lock (Page 40 D0.b$bit)",
                    bitLabel = "L_${range.first}_${range.second}"
                )
            }
        }
        if ((d0 and 0xC0) != 0) {
            reservedNotes += "Page 40 D0 bits 6–7 (0x${(d0 and 0xC0).toHex()}) are RFU on NTAG213 and ignored for lock status."
        }
        if ((d1 and 0x01) != 0) blockLockControls += "BL_16_23 (Page 40 D1.b0: freezes dynamic lock bits for Pages 16–23)"
        if ((d1 and 0x02) != 0) blockLockControls += "BL_24_31 (Page 40 D1.b1: freezes dynamic lock bits for Pages 24–31)"
        if ((d1 and 0x04) != 0) blockLockControls += "BL_32_39 (Page 40 D1.b2: freezes dynamic lock bits for Pages 32–39)"
        if ((d1 and 0xF8) != 0) {
            reservedNotes += "Page 40 D1 bits 3–7 (0x${(d1 and 0xF8).toHex()}) are RFU on NTAG213 (not page locks)."
        }
        if (d2 != 0) {
            reservedNotes += "Page 40 D2 = 0x${d2.toHex()} is RFU/factory byte on NTAG213 (not a user memory lock)."
        }
    }

    /**
     * NXP NTAG215 Datasheet Section 8.5.3 (Page 130):
     * - D0 b0..b7: 16-page granularity locks (16–31 .. 112–127, 128–129)
     * - D1 b0..b3: Block-Lock controls BL_16_47, BL_48_79, BL_80_111, BL_112_129; b4..b7 RFU
     * - D2 b0..b7: RFU
     */
    private fun decodeNtag215DynamicLocks(
        d0: Int,
        d1: Int,
        d2: Int,
        lockedRanges: MutableList<DecodedLockRange>,
        blockLockControls: MutableList<String>,
        reservedNotes: MutableList<String>
    ) {
        val pageGroups = listOf(
            0 to (16 to 31),
            1 to (32 to 47),
            2 to (48 to 63),
            3 to (64 to 79),
            4 to (80 to 95),
            5 to (96 to 111),
            6 to (112 to 127),
            7 to (128 to 129)
        )
        pageGroups.forEach { (bit, range) ->
            if ((d0 and (1 shl bit)) != 0) {
                lockedRanges += DecodedLockRange(
                    startPage = range.first,
                    endPage = range.second,
                    source = "NTAG215 Dynamic Lock (Page 130 D0.b$bit)",
                    bitLabel = "L_${range.first}_${range.second}"
                )
            }
        }
        if ((d1 and 0x01) != 0) blockLockControls += "BL_16_47 (Page 130 D1.b0)"
        if ((d1 and 0x02) != 0) blockLockControls += "BL_48_79 (Page 130 D1.b1)"
        if ((d1 and 0x04) != 0) blockLockControls += "BL_80_111 (Page 130 D1.b2)"
        if ((d1 and 0x08) != 0) blockLockControls += "BL_112_129 (Page 130 D1.b3)"
        if ((d1 and 0xF0) != 0) {
            reservedNotes += "Page 130 D1 bits 4–7 (0x${(d1 and 0xF0).toHex()}) are RFU on NTAG215."
        }
        if (d2 != 0) {
            reservedNotes += "Page 130 D2 = 0x${d2.toHex()} is RFU on NTAG215 (not a page lock)."
        }
    }

    /**
     * NXP NTAG216 Datasheet Section 8.5.3 (Page 226):
     * - D0 b0..b7: 16-page granularity locks (16–31 .. 128–143)
     * - D1 b0..b5: 16-page granularity locks (144–159 .. 208–223, 224–225); b6..b7 RFU
     * - D2 b0..b6: Block-Lock controls BL_16_47 .. BL_208_225; b7 RFU
     */
    private fun decodeNtag216DynamicLocks(
        d0: Int,
        d1: Int,
        d2: Int,
        lockedRanges: MutableList<DecodedLockRange>,
        blockLockControls: MutableList<String>,
        reservedNotes: MutableList<String>
    ) {
        val d0Groups = listOf(
            0 to (16 to 31),
            1 to (32 to 47),
            2 to (48 to 63),
            3 to (64 to 79),
            4 to (80 to 95),
            5 to (96 to 111),
            6 to (112 to 127),
            7 to (128 to 143)
        )
        d0Groups.forEach { (bit, range) ->
            if ((d0 and (1 shl bit)) != 0) {
                lockedRanges += DecodedLockRange(
                    startPage = range.first,
                    endPage = range.second,
                    source = "NTAG216 Dynamic Lock (Page 226 D0.b$bit)",
                    bitLabel = "L_${range.first}_${range.second}"
                )
            }
        }
        val d1Groups = listOf(
            0 to (144 to 159),
            1 to (160 to 175),
            2 to (176 to 191),
            3 to (192 to 207),
            4 to (208 to 223),
            5 to (224 to 225)
        )
        d1Groups.forEach { (bit, range) ->
            if ((d1 and (1 shl bit)) != 0) {
                lockedRanges += DecodedLockRange(
                    startPage = range.first,
                    endPage = range.second,
                    source = "NTAG216 Dynamic Lock (Page 226 D1.b$bit)",
                    bitLabel = "L_${range.first}_${range.second}"
                )
            }
        }
        if ((d1 and 0xC0) != 0) {
            reservedNotes += "Page 226 D1 bits 6–7 (0x${(d1 and 0xC0).toHex()}) are RFU on NTAG216."
        }
        val blLabels = listOf("BL_16_47", "BL_48_79", "BL_80_111", "BL_112_143", "BL_144_175", "BL_176_207", "BL_208_225")
        blLabels.forEachIndexed { bit, label ->
            if ((d2 and (1 shl bit)) != 0) blockLockControls += "$label (Page 226 D2.b$bit)"
        }
        if ((d2 and 0x80) != 0) {
            reservedNotes += "Page 226 D2 bit 7 is RFU on NTAG216."
        }
    }

    private fun decodeUltralightCDynamicLocks(
        d0: Int,
        d1: Int,
        d2: Int,
        lockedRanges: MutableList<DecodedLockRange>,
        blockLockControls: MutableList<String>,
        reservedNotes: MutableList<String>
    ) {
        val d0Groups = listOf(
            1 to (16 to 19),
            2 to (20 to 23),
            3 to (24 to 27),
            4 to (28 to 31),
            5 to (32 to 35),
            6 to (36 to 39),
            7 to (40 to 40)
        )
        if ((d0 and 0x01) != 0) blockLockControls += "BL_40_43 (Ultralight C Page 40 D0.b0)"
        d0Groups.forEach { (bit, range) ->
            if ((d0 and (1 shl bit)) != 0) {
                lockedRanges += DecodedLockRange(
                    startPage = range.first,
                    endPage = range.second,
                    source = "Ultralight C Dynamic Lock (Page 40 D0.b$bit)",
                    bitLabel = "L_${range.first}_${range.second}"
                )
            }
        }
        if ((d1 and 0x01) != 0) blockLockControls += "BL_16_27 (Page 40 D1.b0)"
        if ((d1 and 0x02) != 0) blockLockControls += "BL_28_39 (Page 40 D1.b1)"
        if ((d1 and 0x04) != 0) lockedRanges += DecodedLockRange(41, 41, "Ultralight C Dynamic Lock (Page 40 D1.b2)", "L_CNT")
        if ((d1 and 0x08) != 0) lockedRanges += DecodedLockRange(42, 42, "Ultralight C Dynamic Lock (Page 40 D1.b3)", "L_AUTH0")
        if ((d1 and 0x10) != 0) lockedRanges += DecodedLockRange(43, 43, "Ultralight C Dynamic Lock (Page 40 D1.b4)", "L_AUTH1")
        if ((d1 and 0xE0) != 0 || d2 != 0) {
            reservedNotes += "Ultralight C Page 40 reserved/RFU bits (D1=0x${d1.toHex()}, D2=0x${d2.toHex()}) ignored."
        }
    }

    private fun decodeUltralightEv1DynamicLocks(
        d0: Int,
        d1: Int,
        d2: Int,
        lockedRanges: MutableList<DecodedLockRange>,
        blockLockControls: MutableList<String>,
        reservedNotes: MutableList<String>
    ) {
        val d0Groups = listOf(
            0 to (16 to 19),
            1 to (20 to 23),
            2 to (24 to 27),
            3 to (28 to 31),
            4 to (32 to 35)
        )
        d0Groups.forEach { (bit, range) ->
            if ((d0 and (1 shl bit)) != 0) {
                lockedRanges += DecodedLockRange(
                    startPage = range.first,
                    endPage = range.second,
                    source = "Ultralight EV1 Dynamic Lock (Page 36 D0.b$bit)",
                    bitLabel = "L_${range.first}_${range.second}"
                )
            }
        }
        if ((d0 and 0xE0) != 0) reservedNotes += "Ultralight EV1 Page 36 D0 bits 5–7 are RFU."
        if ((d1 and 0x07) != 0) blockLockControls += "Ultralight EV1 Block-Lock control bits set (D1=0x${(d1 and 0x07).toHex()})"
        if (d2 != 0) reservedNotes += "Ultralight EV1 Page 36 D2=0x${d2.toHex()} is RFU."
    }

    private fun Int.toHex(): String = this.and(0xFF).toString(16).uppercase().padStart(2, '0')
}
