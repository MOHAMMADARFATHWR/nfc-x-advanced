package com.example.nfcx.domain.engine

import com.example.nfcx.domain.model.NdefRecordInfo
import com.example.nfcx.domain.model.NdefRecordKind
import com.example.nfcx.domain.model.NdefSummary
import com.example.nfcx.domain.model.RawTagSnapshot
import java.nio.charset.Charset

/**
 * Pure byte-level NFC Forum NDEF Message & Record parser and validator.
 * Handles short/normal records, ID fields, RTD Text, RTD URI, MIME, Wi-Fi WSC,
 * vCard contacts, Android Application Records (AAR), Smart Poster, and External types.
 */
class NdefParserEngine {

    private val uriPrefixTable = arrayOf(
        "",
        "http://www.",
        "https://www.",
        "http://",
        "https://",
        "tel:",
        "mailto:",
        "ftp://anonymous:anonymous@",
        "ftp://ftp.",
        "ftps://",
        "sftp://",
        "smb://",
        "nfs://",
        "ftp://",
        "dav://",
        "news:",
        "telnet://",
        "imap:",
        "rtsp://",
        "urn:",
        "pop:",
        "sip:",
        "sips:",
        "tftp:",
        "btspp://",
        "btl2cap://",
        "btgoep://",
        "tcpobex://",
        "irdaobex://",
        "file://",
        "urn:epc:id:",
        "urn:epc:tag:",
        "urn:epc:pat:",
        "urn:epc:raw:",
        "urn:epc:",
        "urn:nfc:"
    )

    fun parseFromSnapshot(snapshot: RawTagSnapshot): NdefSummary {
        val rawHex = snapshot.ndefRawBytesHex?.takeIf { it.isNotBlank() }
        if (rawHex == null) {
            return NdefSummary(
                isPresent = false,
                isWritable = snapshot.ndefIsWritable,
                canMakeReadOnly = snapshot.ndefCanMakeReadOnly,
                maxSizeBytes = snapshot.ndefMaxSizeBytes,
                usedSizeBytes = 0,
                rawMessageHex = null,
                records = emptyList(),
                validationIssues = emptyList()
            )
        }
        val rawBytes = runCatching { HexUtils.hexToBytes(rawHex) }.getOrElse {
            return NdefSummary(
                isPresent = true,
                isWritable = snapshot.ndefIsWritable,
                canMakeReadOnly = snapshot.ndefCanMakeReadOnly,
                maxSizeBytes = snapshot.ndefMaxSizeBytes,
                usedSizeBytes = 0,
                rawMessageHex = rawHex,
                records = emptyList(),
                validationIssues = listOf("Malformed raw NDEF hex buffer.")
            )
        }
        val (records, issues) = parseBytes(rawBytes)
        return NdefSummary(
            isPresent = true,
            isWritable = snapshot.ndefIsWritable,
            canMakeReadOnly = snapshot.ndefCanMakeReadOnly,
            maxSizeBytes = snapshot.ndefMaxSizeBytes,
            usedSizeBytes = rawBytes.size,
            rawMessageHex = HexUtils.bytesToHex(rawBytes),
            records = records,
            validationIssues = issues
        )
    }

    fun parseBytes(data: ByteArray): Pair<List<NdefRecordInfo>, List<String>> {
        if (data.isEmpty()) return emptyList<NdefRecordInfo>() to listOf("NDEF buffer is empty.")
        val records = mutableListOf<NdefRecordInfo>()
        val issues = mutableListOf<String>()
        var offset = 0
        var recordIndex = 0
        var sawMessageBegin = false
        var sawMessageEnd = false

        while (offset < data.size) {
            val header = data[offset].toInt() and 0xFF
            offset++

            val mb = (header and 0x80) != 0
            val me = (header and 0x40) != 0
            val cf = (header and 0x20) != 0
            val sr = (header and 0x10) != 0
            val il = (header and 0x08) != 0
            val tnf = header and 0x07

            if (recordIndex == 0) {
                if (!mb) issues += "First NDEF record is missing the Message Begin (MB) flag."
                sawMessageBegin = mb
            }
            if (cf) {
                issues += "Record #$recordIndex uses chunked payload flag (CF=1)."
            }

            if (offset >= data.size) {
                issues += "Truncated NDEF record #$recordIndex before TYPE_LENGTH."
                break
            }
            val typeLength = data[offset].toInt() and 0xFF
            offset++

            val payloadLength: Int = if (sr) {
                if (offset >= data.size) {
                    issues += "Truncated NDEF short record #$recordIndex before PAYLOAD_LENGTH."
                    break
                }
                val len = data[offset].toInt() and 0xFF
                offset++
                len
            } else {
                if (offset + 4 > data.size) {
                    issues += "Truncated NDEF record #$recordIndex before 32-bit PAYLOAD_LENGTH."
                    break
                }
                val len = ((data[offset].toInt() and 0xFF) shl 24) or
                    ((data[offset + 1].toInt() and 0xFF) shl 16) or
                    ((data[offset + 2].toInt() and 0xFF) shl 8) or
                    (data[offset + 3].toInt() and 0xFF)
                offset += 4
                len
            }

            val idLength = if (il) {
                if (offset >= data.size) {
                    issues += "Truncated NDEF record #$recordIndex before ID_LENGTH."
                    break
                }
                val len = data[offset].toInt() and 0xFF
                offset++
                len
            } else 0

            if (payloadLength < 0 || offset + typeLength + idLength + payloadLength > data.size) {
                issues += "NDEF record #$recordIndex length exceeds remaining buffer (${data.size - offset} bytes left)."
                break
            }

            val typeBytes = data.copyOfRange(offset, offset + typeLength)
            offset += typeLength
            offset += idLength // skip record ID
            val payloadBytes = data.copyOfRange(offset, offset + payloadLength)
            offset += payloadLength

            records += decodeRecord(recordIndex, tnf, typeBytes, payloadBytes)
            recordIndex++

            if (me) {
                sawMessageEnd = true
                break
            }
        }

        if (records.isNotEmpty() && !sawMessageBegin) {
            issues += "NDEF stream did not start with MB=1."
        }
        if (records.isNotEmpty() && !sawMessageEnd) {
            issues += "NDEF stream ended without Message End (ME=1) flag."
        }
        return records to issues
    }

    private fun decodeRecord(
        index: Int,
        tnf: Int,
        typeBytes: ByteArray,
        payload: ByteArray
    ): NdefRecordInfo {
        val tnfName = when (tnf) {
            0x00 -> "TNF_EMPTY (0x00)"
            0x01 -> "TNF_WELL_KNOWN (0x01)"
            0x02 -> "TNF_MIME_MEDIA (0x02)"
            0x03 -> "TNF_ABSOLUTE_URI (0x03)"
            0x04 -> "TNF_EXTERNAL_TYPE (0x04)"
            0x05 -> "TNF_UNKNOWN (0x05)"
            0x06 -> "TNF_UNCHANGED (0x06)"
            else -> "TNF_RESERVED (0x07)"
        }
        val typeString = String(typeBytes, Charsets.US_ASCII)
        var kind = NdefRecordKind.UNKNOWN
        var languageCode: String? = null
        var decoded = HexUtils.bytesToAscii(payload)
        var valid = true
        var validationNote = "Valid NDEF record structure."

        when (tnf) {
            0x00 -> {
                kind = NdefRecordKind.EMPTY
                decoded = "(Empty NDEF record)"
            }
            0x01 -> {
                when (typeString) {
                    "T" -> {
                        kind = NdefRecordKind.TEXT
                        if (payload.isEmpty()) {
                            valid = false
                            validationNote = "RTD Text payload missing status byte."
                            decoded = ""
                        } else {
                            val status = payload[0].toInt() and 0xFF
                            val isUtf16 = (status and 0x80) != 0
                            val langLen = status and 0x3F
                            if (1 + langLen <= payload.size) {
                                languageCode = String(payload, 1, langLen, Charsets.US_ASCII)
                                val charset: Charset = if (isUtf16) Charsets.UTF_16 else Charsets.UTF_8
                                decoded = String(payload, 1 + langLen, payload.size - 1 - langLen, charset)
                            } else {
                                valid = false
                                validationNote = "RTD Text language length exceeds payload size."
                                decoded = HexUtils.bytesToAscii(payload)
                            }
                        }
                    }
                    "U" -> {
                        kind = NdefRecordKind.URI
                        if (payload.isEmpty()) {
                            valid = false
                            validationNote = "RTD URI payload missing prefix identifier byte."
                            decoded = ""
                        } else {
                            val prefixIdx = payload[0].toInt() and 0xFF
                            val prefix = uriPrefixTable.getOrElse(prefixIdx) { "" }
                            val body = String(payload, 1, payload.size - 1, Charsets.UTF_8)
                            decoded = prefix + body
                        }
                    }
                    "Sp" -> {
                        kind = NdefRecordKind.SMART_POSTER
                        val nested = parseBytes(payload).first
                        decoded = if (nested.isNotEmpty()) {
                            nested.joinToString(" | ") { "${it.recordKind.label}: ${it.decodedPayload}" }
                        } else {
                            "Smart Poster (${payload.size} bytes)"
                        }
                    }
                    else -> {
                        decoded = "Well-Known [$typeString]: ${HexUtils.bytesToAscii(payload)}"
                    }
                }
            }
            0x02 -> {
                val lowerMime = typeString.lowercase()
                when {
                    lowerMime == "application/vnd.wfa.wsc" -> {
                        kind = NdefRecordKind.WIFI_CONFIG
                        decoded = parseWifiWscSummary(payload)
                    }
                    lowerMime == "text/vcard" || lowerMime == "text/x-vcard" -> {
                        kind = NdefRecordKind.VCARD_CONTACT
                        decoded = String(payload, Charsets.UTF_8).trim()
                    }
                    else -> {
                        kind = NdefRecordKind.MIME
                        decoded = String(payload, Charsets.UTF_8).trim().ifBlank { HexUtils.bytesToAscii(payload) }
                    }
                }
            }
            0x03 -> {
                kind = NdefRecordKind.URI
                decoded = typeString.ifBlank { String(payload, Charsets.UTF_8) }
            }
            0x04 -> {
                if (typeString == "android.com:pkg") {
                    kind = NdefRecordKind.ANDROID_APP
                    decoded = String(payload, Charsets.UTF_8)
                } else {
                    kind = NdefRecordKind.EXTERNAL
                    decoded = String(payload, Charsets.UTF_8).ifBlank { HexUtils.bytesToAscii(payload) }
                }
            }
        }

        return NdefRecordInfo(
            index = index,
            tnf = tnf,
            tnfName = tnfName,
            typeHex = HexUtils.bytesToHex(typeBytes),
            typeString = typeString.ifBlank { "(none)" },
            recordKind = kind,
            decodedPayload = decoded,
            languageCode = languageCode,
            payloadHex = HexUtils.bytesToHex(payload),
            payloadSizeBytes = payload.size,
            isValid = valid,
            validationNote = validationNote
        )
    }

    /**
     * Parses non-sensitive WSC Wi-Fi TLV metadata (SSID, Auth Type) without exposing raw passphrases in summaries.
     */
    private fun parseWifiWscSummary(payload: ByteArray): String {
        var idx = 0
        var ssid: String? = null
        var authLabel = "WPA/WPA2"
        var hasCredentialKey = false

        while (idx + 4 <= payload.size) {
            val tag = ((payload[idx].toInt() and 0xFF) shl 8) or (payload[idx + 1].toInt() and 0xFF)
            val len = ((payload[idx + 2].toInt() and 0xFF) shl 8) or (payload[idx + 3].toInt() and 0xFF)
            idx += 4
            if (tag == 0x100E) {
                // Credential container: descend into nested TLVs
                continue
            }
            if (idx + len > payload.size) break
            when (tag) {
                0x1045 -> ssid = String(payload, idx, len, Charsets.UTF_8)
                0x1027 -> hasCredentialKey = len > 0
                0x1003 -> if (len == 2) {
                    val authCode = ((payload[idx].toInt() and 0xFF) shl 8) or (payload[idx + 1].toInt() and 0xFF)
                    authLabel = when (authCode) {
                        0x0001 -> "Open"
                        0x0020 -> "WPA2-Personal"
                        0x0022 -> "WPA/WPA2-Personal"
                        else -> "Auth(0x${authCode.toString(16).uppercase()})"
                    }
                }
            }
            idx += len
        }
        return buildString {
            append("Wi-Fi SSID: ${ssid ?: "Unknown"}")
            append(" • Security: $authLabel")
            if (hasCredentialKey) append(" • Passphrase Present (Redacted)")
        }
    }
}
