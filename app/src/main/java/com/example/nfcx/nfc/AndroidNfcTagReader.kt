package com.example.nfcx.nfc

import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.nfc.tech.MifareClassic
import android.nfc.tech.MifareUltralight
import android.nfc.tech.Ndef
import android.nfc.tech.NfcA
import android.nfc.tech.NfcB
import android.nfc.tech.NfcF
import android.nfc.tech.NfcV
import android.os.SystemClock
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.NfcTechnology
import com.example.nfcx.domain.model.RawTagSnapshot

/**
 * Real Android NFC Tag inspector using documented android.nfc.tech.* APIs.
 * Operates in strict read-only diagnostic mode and never fabricates unreadable pages
 * or performs unauthorized key recovery.
 */
class AndroidNfcTagReader {

    fun inspectTag(tag: Tag): RawTagSnapshot {
        val startMs = SystemClock.elapsedRealtime()
        val uidHex = HexUtils.normalizeUidColon(tag.id ?: ByteArray(0))
        val techs = tag.techList.mapNotNull { NfcTechnology.fromAndroidClassName(it) }
        val notes = mutableListOf<String>()

        var atqaHex: String? = null
        var sakHex: String? = null
        var atsHex: String? = null
        var getVersionHex: String? = null
        var nfcBAppDataHex: String? = null
        var nfcBProtocolInfoHex: String? = null
        var felicaManufacturerHex: String? = null
        var felicaSystemCodeHex: String? = null
        var iso15693DsfIdHex: String? = null
        var iso15693ResponseFlagsHex: String? = null
        var iso15693BlockCount: Int? = null
        var iso15693BlockSize: Int? = null
        var mifareClassicSectorCount: Int? = null
        var mifareClassicBlockCount: Int? = null
        var mifareClassicSizeBytes: Int? = null
        var mifareUltralightType: Int? = null
        var ndefRawBytesHex: String? = null
        var ndefMaxSizeBytes: Int? = null
        var ndefIsWritable: Boolean? = null
        var ndefCanMakeReadOnly: Boolean? = null
        var ndefTypeName: String? = null
        var desfireVersionHex: String? = null
        var ndefAppSelectable: Boolean? = null
        var maxTransceiveLen: Int? = null
        var timeoutMs: Int? = null
        val readablePages = mutableMapOf<Int, String>()
        val unreadablePages = mutableSetOf<Int>()

        // 1. NDEF inspection (safe read-only)
        Ndef.get(tag)?.let { ndef ->
            runCatching {
                ndef.connect()
                ndefMaxSizeBytes = ndef.maxSize
                ndefIsWritable = ndef.isWritable
                ndefCanMakeReadOnly = ndef.canMakeReadOnly()
                ndefTypeName = ndef.type
                val msg = ndef.ndefMessage ?: ndef.cachedNdefMessage
                if (msg != null) {
                    ndefRawBytesHex = HexUtils.bytesToHex(msg.toByteArray())
                }
            }.onFailure {
                notes += "NDEF read skipped or unavailable: ${it.message ?: "I/O"}"
            }
            runCatching { ndef.close() }
        }

        // 2. NFC-A (ISO 14443-3A) + documented GET_VERSION & Type 2 page reads
        NfcA.get(tag)?.let { nfcA ->
            atqaHex = HexUtils.bytesToHex(nfcA.atqa ?: ByteArray(0), "")
            sakHex = nfcA.sak.toInt().and(0xFF).toString(16).uppercase().padStart(2, '0')
            maxTransceiveLen = nfcA.maxTransceiveLength
            timeoutMs = nfcA.timeout

            // Only issue Type 2 GET_VERSION / READ on SAK=00 Type 2 transponders
            if (nfcA.sak.toInt() == 0x00) {
                runCatching {
                    nfcA.connect()
                    // Documented NXP GET_VERSION command (0x60)
                    runCatching {
                        val ver = nfcA.transceive(byteArrayOf(0x60.toByte()))
                        if (ver != null && ver.size == 8) {
                            getVersionHex = HexUtils.bytesToHex(ver)
                        }
                    }

                    val expectedPages = when (
                        getVersionHex?.let { runCatching { HexUtils.hexToBytes(it)[6].toInt() and 0xFF }.getOrNull() }
                    ) {
                        0x0F -> 45
                        0x11 -> 135
                        0x13 -> 231
                        else -> 45
                    }

                    // Read pages in 4-page blocks (16 bytes per READ 0x30); stop gracefully on NACK/auth boundary
                    var page = 0
                    while (page < expectedPages) {
                        val resp = runCatching {
                            nfcA.transceive(byteArrayOf(0x30.toByte(), page.toByte()))
                        }.getOrNull()
                        if (resp != null && resp.size == 16) {
                            for (offset in 0 until 4) {
                                val targetPage = page + offset
                                if (targetPage < expectedPages) {
                                    // Skip write-only PWD/PACK pages on NTAG21x
                                    if (targetPage >= expectedPages - 2 && expectedPages >= 45) {
                                        unreadablePages += targetPage
                                    } else {
                                        val slice = resp.copyOfRange(offset * 4, offset * 4 + 4)
                                        readablePages[targetPage] = HexUtils.bytesToHex(slice)
                                    }
                                }
                            }
                        } else {
                            for (offset in 0 until 4) {
                                val targetPage = page + offset
                                if (targetPage < expectedPages) unreadablePages += targetPage
                            }
                            // Reconnect after NACK since Type 2 tags halt on error
                            runCatching {
                                nfcA.close()
                                nfcA.connect()
                            }
                        }
                        page += 4
                    }
                }.onFailure {
                    notes += "NFC-A page read stopped: ${it.message ?: "Tag moved"}"
                }
                runCatching { nfcA.close() }
            }
        }

        // 3. MIFARE Ultralight type metadata
        MifareUltralight.get(tag)?.let { ul ->
            mifareUltralightType = ul.type
        }

        // 4. MIFARE Classic hardware capability metadata (STRICTLY NO UNAUTHORIZED KEY RECOVERY)
        MifareClassic.get(tag)?.let { mc ->
            mifareClassicSectorCount = mc.sectorCount
            mifareClassicBlockCount = mc.blockCount
            mifareClassicSizeBytes = mc.size
            notes += "MIFARE Classic hardware support detected (${mc.sectorCount} sectors). Unauthenticated sectors are intentionally not probed."
        }

        // 5. ISO-DEP (ISO 14443-4) + safe read-only DESFire GET_VERSION / NDEF AID SELECT
        IsoDep.get(tag)?.let { isoDep ->
            val hist = isoDep.historicalBytes ?: isoDep.hiLayerResponse
            if (hist != null && hist.isNotEmpty()) {
                atsHex = HexUtils.bytesToHex(hist)
            }
            maxTransceiveLen = isoDep.maxTransceiveLength
            timeoutMs = isoDep.timeout

            runCatching {
                isoDep.connect()
                // Safe read-only DESFire wrapped GET_VERSION: 90 60 00 00 00
                runCatching {
                    val verResp = isoDep.transceive(byteArrayOf(0x90.toByte(), 0x60.toByte(), 0x00, 0x00, 0x00))
                    if (verResp != null && verResp.size >= 9) {
                        val sw1 = verResp[verResp.size - 2].toInt() and 0xFF
                        val sw2 = verResp[verResp.size - 1].toInt() and 0xFF
                        if (sw1 == 0x91 && (sw2 == 0xAF || sw2 == 0x00)) {
                            desfireVersionHex = HexUtils.bytesToHex(verResp.copyOfRange(0, verResp.size - 2))
                        }
                    }
                }
                // Safe read-only NDEF Application AID Select (D2760000850101)
                runCatching {
                    val selectNdef = HexUtils.hexToBytes("00 A4 04 00 07 D2 76 00 00 85 01 01 00")
                    val selResp = isoDep.transceive(selectNdef)
                    if (selResp != null && selResp.size >= 2) {
                        val sw1 = selResp[selResp.size - 2].toInt() and 0xFF
                        val sw2 = selResp[selResp.size - 1].toInt() and 0xFF
                        ndefAppSelectable = (sw1 == 0x90 && sw2 == 0x00)
                    }
                }
            }.onFailure {
                notes += "ISO-DEP diagnostic probe incomplete: ${it.message ?: "I/O"}"
            }
            runCatching { isoDep.close() }
        }

        // 6. NFC-B (ISO 14443-3B)
        NfcB.get(tag)?.let { nfcB ->
            nfcBAppDataHex = HexUtils.bytesToHex(nfcB.applicationData ?: ByteArray(0))
            nfcBProtocolInfoHex = HexUtils.bytesToHex(nfcB.protocolInfo ?: ByteArray(0))
        }

        // 7. NFC-F (FeliCa)
        NfcF.get(tag)?.let { nfcF ->
            felicaManufacturerHex = HexUtils.bytesToHex(nfcF.manufacturer ?: ByteArray(0))
            felicaSystemCodeHex = HexUtils.bytesToHex(nfcF.systemCode ?: ByteArray(0))
        }

        // 8. NFC-V (ISO 15693) safe read-only GET_SYSTEM_INFORMATION + READ_SINGLE_BLOCK
        NfcV.get(tag)?.let { nfcV ->
            iso15693DsfIdHex = nfcV.dsfId.toInt().and(0xFF).toString(16).uppercase().padStart(2, '0')
            iso15693ResponseFlagsHex = nfcV.responseFlags.toInt().and(0xFF).toString(16).uppercase().padStart(2, '0')
            runCatching {
                nfcV.connect()
                // Documented ISO 15693 GET_SYSTEM_INFORMATION (0x02, 0x2B)
                runCatching {
                    val sysInfo = nfcV.transceive(byteArrayOf(0x02, 0x2B))
                    if (sysInfo != null && sysInfo.size >= 14 && sysInfo[0].toInt() == 0x00) {
                        val infoFlags = sysInfo[1].toInt() and 0xFF
                        var idx = 10 // flags + infoFlags + 8-byte UID
                        if ((infoFlags and 0x01) != 0) idx++ // DSFID
                        if ((infoFlags and 0x02) != 0) idx++ // AFI
                        if ((infoFlags and 0x04) != 0 && idx + 1 < sysInfo.size) {
                            iso15693BlockCount = (sysInfo[idx].toInt() and 0xFF) + 1
                            iso15693BlockSize = (sysInfo[idx + 1].toInt() and 0x1F) + 1
                        }
                    }
                }
                val limit = (iso15693BlockCount ?: 28).coerceAtMost(64)
                for (block in 0 until limit) {
                    val resp = runCatching {
                        nfcV.transceive(byteArrayOf(0x02, 0x20, block.toByte()))
                    }.getOrNull()
                    if (resp != null && resp.size > 1 && resp[0].toInt() == 0x00) {
                        readablePages[block] = HexUtils.bytesToHex(resp.copyOfRange(1, resp.size))
                    } else {
                        unreadablePages += block
                    }
                }
            }.onFailure {
                notes += "ISO 15693 read stopped: ${it.message ?: "I/O"}"
            }
            runCatching { nfcV.close() }
        }

        val elapsed = (SystemClock.elapsedRealtime() - startMs).coerceAtLeast(1L)

        return RawTagSnapshot(
            uidHex = uidHex,
            techList = techs,
            atqaHex = atqaHex,
            sakHex = sakHex,
            atsHex = atsHex,
            getVersionHex = getVersionHex,
            nfcBAppDataHex = nfcBAppDataHex,
            nfcBProtocolInfoHex = nfcBProtocolInfoHex,
            felicaManufacturerHex = felicaManufacturerHex,
            felicaSystemCodeHex = felicaSystemCodeHex,
            iso15693DsfIdHex = iso15693DsfIdHex,
            iso15693ResponseFlagsHex = iso15693ResponseFlagsHex,
            iso15693BlockCount = iso15693BlockCount,
            iso15693BlockSize = iso15693BlockSize,
            mifareClassicSectorCount = mifareClassicSectorCount,
            mifareClassicBlockCount = mifareClassicBlockCount,
            mifareClassicSizeBytes = mifareClassicSizeBytes,
            mifareUltralightType = mifareUltralightType,
            ndefRawBytesHex = ndefRawBytesHex,
            ndefMaxSizeBytes = ndefMaxSizeBytes,
            ndefIsWritable = ndefIsWritable,
            ndefCanMakeReadOnly = ndefCanMakeReadOnly,
            ndefTypeName = ndefTypeName,
            readablePages = readablePages,
            unreadablePages = unreadablePages,
            desfireVersionHex = desfireVersionHex,
            ndefAppSelectable = ndefAppSelectable,
            maxTransceiveLengthBytes = maxTransceiveLen,
            timeoutMs = timeoutMs,
            responseTimeMs = elapsed,
            connectionStatus = "Session Complete",
            readerType = "Internal Android NFC",
            readerName = "Built-in NFC Controller",
            isSimulated = false,
            notes = notes
        )
    }
}
