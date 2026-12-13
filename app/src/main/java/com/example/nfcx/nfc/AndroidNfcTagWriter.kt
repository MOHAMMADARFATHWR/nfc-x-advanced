package com.example.nfcx.nfc

import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.Tag
import android.nfc.tech.Ndef
import android.nfc.tech.NdefFormatable
import android.nfc.tech.NfcA
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.TagOperationResult
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.Locale

/**
 * Authorized NFC Tag Management writer with pre-operation validation
 * and post-operation read-back verification.
 */
class AndroidNfcTagWriter {

    fun buildTextMessage(text: String, languageCode: String = Locale.getDefault().language.ifBlank { "en" }): NdefMessage {
        require(text.isNotBlank()) { "Text payload cannot be blank." }
        return NdefMessage(arrayOf(NdefRecord.createTextRecord(languageCode, text)))
    }

    fun buildUriMessage(url: String): NdefMessage {
        val trimmed = url.trim()
        require(trimmed.startsWith("https://") || trimmed.startsWith("http://") || trimmed.startsWith("tel:") || trimmed.startsWith("mailto:")) {
            "URI must begin with https://, http://, tel:, or mailto:."
        }
        return NdefMessage(arrayOf(NdefRecord.createUri(trimmed)))
    }

    fun buildContactVCardMessage(fullName: String, phone: String, email: String): NdefMessage {
        require(fullName.isNotBlank()) { "Contact name is required." }
        val vCard = buildString {
            appendLine("BEGIN:VCARD")
            appendLine("VERSION:3.0")
            appendLine("FN:${fullName.trim()}")
            if (phone.isNotBlank()) appendLine("TEL:${phone.trim()}")
            if (email.isNotBlank()) appendLine("EMAIL:${email.trim()}")
            append("END:VCARD")
        }
        val record = NdefRecord.createMime("text/vcard", vCard.toByteArray(StandardCharsets.UTF_8))
        return NdefMessage(arrayOf(record))
    }

    fun buildWifiConfigMessage(ssid: String, passphrase: String, isOpenNetwork: Boolean): NdefMessage {
        require(ssid.isNotBlank()) { "Wi-Fi SSID cannot be blank." }
        val credentialBody = ByteArrayOutputStream().apply {
            // Network Index (0x1026) = 1
            writeTlv(0x1026, byteArrayOf(0x01))
            // SSID (0x1045)
            writeTlv(0x1045, ssid.toByteArray(StandardCharsets.UTF_8))
            // Authentication Type (0x1003): 0x0001 Open, 0x0020 WPA2-Personal
            writeTlv(0x1003, if (isOpenNetwork) byteArrayOf(0x00, 0x01) else byteArrayOf(0x00, 0x20))
            // Encryption Type (0x100F): 0x0001 None, 0x0008 AES
            writeTlv(0x100F, if (isOpenNetwork) byteArrayOf(0x00, 0x01) else byteArrayOf(0x00, 0x08))
            // Network Key (0x1027)
            if (!isOpenNetwork) {
                writeTlv(0x1027, passphrase.toByteArray(StandardCharsets.UTF_8))
            }
        }.toByteArray()

        val fullPayload = ByteArrayOutputStream().apply {
            // Credential Container (0x100E)
            writeTlv(0x100E, credentialBody)
        }.toByteArray()

        val record = NdefRecord.createMime("application/vnd.wfa.wsc", fullPayload)
        return NdefMessage(arrayOf(record))
    }

    fun buildAppLaunchMessage(packageName: String): NdefMessage {
        val cleaned = packageName.trim()
        require(cleaned.matches(Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$"))) {
            "Provide a valid Android package name (e.g., com.example.app)."
        }
        return NdefMessage(arrayOf(NdefRecord.createApplicationRecord(cleaned)))
    }

    fun writeNdefMessage(tag: Tag, message: NdefMessage, operationLabel: String): TagOperationResult {
        val messageBytes = message.toByteArray()
        val ndef = Ndef.get(tag)
        if (ndef != null) {
            return runCatching {
                ndef.connect()
                val preCheck = "Pre-check: NDEF writable=${ndef.isWritable}, max=${ndef.maxSize} B, payload=${messageBytes.size} B"
                if (!ndef.isWritable) {
                    ndef.close()
                    return TagOperationResult(
                        success = false,
                        operationName = operationLabel,
                        preValidationSummary = preCheck,
                        postVerificationSummary = "Aborted prior to write.",
                        message = "Tag is read-only or permanently locked."
                    )
                }
                if (messageBytes.size > ndef.maxSize) {
                    ndef.close()
                    return TagOperationResult(
                        success = false,
                        operationName = operationLabel,
                        preValidationSummary = preCheck,
                        postVerificationSummary = "Aborted prior to write.",
                        message = "Payload (${messageBytes.size} B) exceeds tag capacity (${ndef.maxSize} B)."
                    )
                }
                ndef.writeNdefMessage(message)
                val verified = ndef.ndefMessage?.toByteArray()
                val matches = verified != null && verified.contentEquals(messageBytes)
                ndef.close()
                TagOperationResult(
                    success = matches,
                    operationName = operationLabel,
                    preValidationSummary = preCheck,
                    postVerificationSummary = if (matches) "Post-verify PASS: Read-back matches ${messageBytes.size} bytes." else "Post-verify WARN: Tag read-back differed.",
                    message = if (matches) "Authorized NDEF write verified." else "Write completed but read-back verification failed."
                )
            }.getOrElse { err ->
                runCatching { ndef.close() }
                TagOperationResult(
                    success = false,
                    operationName = operationLabel,
                    preValidationSummary = "NDEF handle acquired.",
                    postVerificationSummary = "Operation failed.",
                    message = "Write error: ${err.message ?: "Tag communication lost"}"
                )
            }
        }

        val formatable = NdefFormatable.get(tag)
        if (formatable != null) {
            return runCatching {
                formatable.connect()
                formatable.format(message)
                formatable.close()
                TagOperationResult(
                    success = true,
                    operationName = "$operationLabel (Auto-Format)",
                    preValidationSummary = "Pre-check: Tag supports NdefFormatable; payload ${messageBytes.size} B.",
                    postVerificationSummary = "Tag formatted to NDEF and initial payload written.",
                    message = "Tag formatted and written successfully."
                )
            }.getOrElse { err ->
                runCatching { formatable.close() }
                TagOperationResult(
                    success = false,
                    operationName = operationLabel,
                    preValidationSummary = "NdefFormatable handle acquired.",
                    postVerificationSummary = "Format failed.",
                    message = "Format error: ${err.message ?: "Communication error"}"
                )
            }
        }

        return TagOperationResult(
            success = false,
            operationName = operationLabel,
            preValidationSummary = "Pre-check failed: Tag does not expose Ndef or NdefFormatable.",
            postVerificationSummary = "No write attempted.",
            message = "This tag family does not support standard NDEF writing."
        )
    }

    fun formatTagEmpty(tag: Tag): TagOperationResult {
        val emptyRecord = NdefRecord(NdefRecord.TNF_EMPTY, ByteArray(0), ByteArray(0), ByteArray(0))
        return writeNdefMessage(tag, NdefMessage(arrayOf(emptyRecord)), "Format NDEF Tag")
    }

    fun makeReadOnly(tag: Tag): TagOperationResult {
        val ndef = Ndef.get(tag) ?: return TagOperationResult(
            success = false,
            operationName = "Permanent Read-Only Lock",
            preValidationSummary = "Pre-check failed: Tag is not NDEF formatted.",
            postVerificationSummary = "No lock attempted.",
            message = "Tag must expose NDEF before locking."
        )
        return runCatching {
            ndef.connect()
            val canLock = ndef.canMakeReadOnly()
            val preCheck = "Pre-check: canMakeReadOnly=$canLock, currentlyWritable=${ndef.isWritable}"
            if (!canLock) {
                ndef.close()
                return TagOperationResult(
                    success = false,
                    operationName = "Permanent Read-Only Lock",
                    preValidationSummary = preCheck,
                    postVerificationSummary = "Lock aborted.",
                    message = "Tag does not support NDEF makeReadOnly()."
                )
            }
            val locked = ndef.makeReadOnly()
            val postWritable = ndef.isWritable
            ndef.close()
            TagOperationResult(
                success = locked && !postWritable,
                operationName = "Permanent Read-Only Lock",
                preValidationSummary = preCheck,
                postVerificationSummary = "Post-verify: locked=$locked, isWritable=$postWritable",
                message = if (locked) "Tag permanently locked to read-only." else "Lock operation rejected by tag."
            )
        }.getOrElse { err ->
            runCatching { ndef.close() }
            TagOperationResult(
                success = false,
                operationName = "Permanent Read-Only Lock",
                preValidationSummary = "NDEF connection opened.",
                postVerificationSummary = "Lock failed.",
                message = "Lock error: ${err.message ?: "Communication error"}"
            )
        }
    }

    /**
     * Documented NTAG213/215/216 password configuration (owner-authorized only).
     * Never logs the password or PACK values.
     */
    fun configureNtagPassword(
        tag: Tag,
        passwordHex4Bytes: String,
        packHex2Bytes: String,
        auth0Page: Int,
        protectReads: Boolean
    ): TagOperationResult {
        val pwd = runCatching { HexUtils.hexToBytes(passwordHex4Bytes) }.getOrNull()
        val pack = runCatching { HexUtils.hexToBytes(packHex2Bytes) }.getOrNull()
        if (pwd == null || pwd.size != 4 || pack == null || pack.size != 2) {
            return TagOperationResult(
                success = false,
                operationName = "NTAG21x Password Configuration",
                preValidationSummary = "Invalid credential length (requires 4-byte PWD and 2-byte PACK).",
                postVerificationSummary = "Aborted prior to RF transceive.",
                message = "Password must be exactly 8 hex characters (4 bytes) and PACK must be 4 hex characters (2 bytes)."
            )
        }

        val nfcA = NfcA.get(tag) ?: return TagOperationResult(
            success = false,
            operationName = "NTAG21x Password Configuration",
            preValidationSummary = "Tag does not support NFC-A.",
            postVerificationSummary = "No write attempted.",
            message = "NTAG21x password configuration requires NFC-A."
        )

        return runCatching {
            nfcA.connect()
            val version = nfcA.transceive(byteArrayOf(0x60.toByte()))
            if (version == null || version.size != 8 || (version[1].toInt() and 0xFF) != 0x04) {
                nfcA.close()
                return TagOperationResult(
                    success = false,
                    operationName = "NTAG21x Password Configuration",
                    preValidationSummary = "GET_VERSION did not confirm NXP NTAG21x silicon.",
                    postVerificationSummary = "Aborted to protect unknown tag.",
                    message = "Confirmed NXP NTAG213/215/216 required before writing PWD/AUTH0 pages."
                )
            }
            val (cfg0Page, cfg1Page, pwdPage, packPage) = when (version[6].toInt() and 0xFF) {
                0x0F -> intArrayOf(41, 42, 43, 44)
                0x11 -> intArrayOf(131, 132, 133, 134)
                0x13 -> intArrayOf(227, 228, 229, 230)
                else -> {
                    nfcA.close()
                    return TagOperationResult(
                        success = false,
                        operationName = "NTAG21x Password Configuration",
                        preValidationSummary = "Unsupported NTAG storage code.",
                        postVerificationSummary = "Aborted.",
                        message = "Only NTAG213, NTAG215, and NTAG216 are supported for password setup."
                    )
                }
            }

            // Write PWD page (0xA2, page, 4 bytes)
            nfcA.transceive(byteArrayOf(0xA2.toByte(), pwdPage.toByte(), pwd[0], pwd[1], pwd[2], pwd[3]))
            // Write PACK page
            nfcA.transceive(byteArrayOf(0xA2.toByte(), packPage.toByte(), pack[0], pack[1], 0x00, 0x00))
            // Read current CFG0/CFG1 so mirror & other bits remain intact
            val cfgRead = nfcA.transceive(byteArrayOf(0x30.toByte(), cfg0Page.toByte()))
            val cfg0 = cfgRead.copyOfRange(0, 4)
            val cfg1 = cfgRead.copyOfRange(4, 8)
            val safeAuth0 = auth0Page.coerceIn(4, cfg0Page)
            cfg0[3] = safeAuth0.toByte()
            cfg1[0] = if (protectReads) (cfg1[0].toInt() or 0x80).toByte() else (cfg1[0].toInt() and 0x7F).toByte()

            nfcA.transceive(byteArrayOf(0xA2.toByte(), cfg1Page.toByte(), cfg1[0], cfg1[1], cfg1[2], cfg1[3]))
            nfcA.transceive(byteArrayOf(0xA2.toByte(), cfg0Page.toByte(), cfg0[0], cfg0[1], cfg0[2], cfg0[3]))

            // Post-verify AUTH0 register
            val verify = nfcA.transceive(byteArrayOf(0x30.toByte(), cfg0Page.toByte()))
            val verifiedAuth0 = verify[3].toInt() and 0xFF
            nfcA.close()
            TagOperationResult(
                success = verifiedAuth0 == safeAuth0,
                operationName = "NTAG21x Password Configuration",
                preValidationSummary = "Pre-check: Confirmed NXP NTAG21x; target AUTH0=Page $safeAuth0, PROT=${if (protectReads) 1 else 0}.",
                postVerificationSummary = "Post-verify: Read back AUTH0=Page $verifiedAuth0. Credentials were NOT stored or logged.",
                message = "NTAG password protection configured and verified."
            )
        }.getOrElse { err ->
            runCatching { nfcA.close() }
            TagOperationResult(
                success = false,
                operationName = "NTAG21x Password Configuration",
                preValidationSummary = "NFC-A session opened.",
                postVerificationSummary = "Configuration failed.",
                message = "Password config error: ${err.message ?: "Tag rejected write (check existing lock/auth)"}"
            )
        }
    }

    private fun ByteArrayOutputStream.writeTlv(tag: Int, value: ByteArray) {
        write((tag shr 8) and 0xFF)
        write(tag and 0xFF)
        write((value.size shr 8) and 0xFF)
        write(value.size and 0xFF)
        write(value)
    }
}
