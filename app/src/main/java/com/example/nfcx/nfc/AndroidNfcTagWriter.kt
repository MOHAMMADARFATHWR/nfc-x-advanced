package com.example.nfcx.nfc

import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.Tag
import android.nfc.tech.Ndef
import android.nfc.tech.NdefFormatable
import android.nfc.tech.NfcA
import com.example.nfcx.domain.engine.HexUtils
import com.example.nfcx.domain.model.TagOperationOutcome
import com.example.nfcx.domain.model.TagOperationResult
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.Locale

/**
 * Low-level Type 2 NFC-A transceive abstraction enabling deterministic unit testing
 * of NTAG21x ACK/NACK write validation and partial-failure reporting.
 */
fun interface NfcATransceiver {
    fun transceive(command: ByteArray): ByteArray
}

/**
 * Interprets NXP NTAG21x Type 2 WRITE (0xA2) ACK/NACK responses.
 * Per NXP NTAG213/215/216 datasheet:
 * - 0x0A (4-bit ACK) indicates write success.
 * - On Android NFC controllers that strip the 4-bit ACK, an empty ByteArray(0) without IOException indicates ACK.
 * - 0x00 = Invalid argument / page out of range
 * - 0x01 = Parity or CRC error
 * - 0x04 = Invalid authentication counter overflow
 * - 0x05 = EEPROM write error / page locked
 */
object NtagAckValidator {

    sealed interface WriteAckResult {
        data object Ack : WriteAckResult
        data class Nack(val codeHex: String, val reason: String) : WriteAckResult
    }

    fun evaluateWriteResponse(response: ByteArray?): WriteAckResult {
        if (response == null) {
            return WriteAckResult.Nack("NULL", "Tag returned null response to WRITE command.")
        }
        if (response.isEmpty()) {
            // Standard Android NfcA behavior when controller consumes 4-bit ACK (0x0A) cleanly
            return WriteAckResult.Ack
        }
        val first = response[0].toInt() and 0xFF
        val nibble = first and 0x0F
        if (first == 0x0A || (response.size == 1 && nibble == 0x0A)) {
            return WriteAckResult.Ack
        }
        val reason = when (nibble) {
            0x00 -> "NACK (0x00): Invalid argument or page out of bounds."
            0x01 -> "NACK (0x01): Parity or CRC framing error."
            0x04 -> "NACK (0x04): Invalid authentication / AUTHLIM counter exceeded."
            0x05 -> "NACK (0x05): EEPROM write error or page permanently locked."
            else -> "Unexpected WRITE response 0x${first.toString(16).uppercase().padStart(2, '0')}."
        }
        return WriteAckResult.Nack("0x${first.toString(16).uppercase().padStart(2, '0')}", reason)
    }
}

/**
 * Authorized NFC Tag Management writer with strict pre-operation validation,
 * per-page ACK/NACK checking, partial-failure tracking, and post-operation verification.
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
            writeTlv(0x1026, byteArrayOf(0x01))
            writeTlv(0x1045, ssid.toByteArray(StandardCharsets.UTF_8))
            writeTlv(0x1003, if (isOpenNetwork) byteArrayOf(0x00, 0x01) else byteArrayOf(0x00, 0x20))
            writeTlv(0x100F, if (isOpenNetwork) byteArrayOf(0x00, 0x01) else byteArrayOf(0x00, 0x08))
            if (!isOpenNetwork) {
                writeTlv(0x1027, passphrase.toByteArray(StandardCharsets.UTF_8))
            }
        }.toByteArray()

        val fullPayload = ByteArrayOutputStream().apply {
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
            val steps = mutableListOf<String>()
            var currentStep = "Pre-check NDEF handle"
            return runCatching {
                ndef.connect()
                val preCheck = "Pre-check: NDEF writable=${ndef.isWritable}, max=${ndef.maxSize} B, payload=${messageBytes.size} B"
                if (!ndef.isWritable) {
                    ndef.close()
                    return TagOperationResult(
                        success = false,
                        outcome = TagOperationOutcome.ABORTED_BEFORE_WRITE,
                        operationName = operationLabel,
                        preValidationSummary = preCheck,
                        postVerificationSummary = "Aborted prior to write.",
                        message = "Tag is read-only or permanently locked.",
                        failedStep = "Pre-check writability"
                    )
                }
                if (messageBytes.size > ndef.maxSize) {
                    ndef.close()
                    return TagOperationResult(
                        success = false,
                        outcome = TagOperationOutcome.ABORTED_BEFORE_WRITE,
                        operationName = operationLabel,
                        preValidationSummary = preCheck,
                        postVerificationSummary = "Aborted prior to write.",
                        message = "Payload (${messageBytes.size} B) exceeds tag capacity (${ndef.maxSize} B).",
                        failedStep = "Pre-check capacity"
                    )
                }
                steps += "Validated NDEF writability & capacity (${messageBytes.size}/${ndef.maxSize} B)"

                currentStep = "Write NDEF message"
                ndef.writeNdefMessage(message)
                steps += "Transmitted NDEF payload (${messageBytes.size} B)"

                currentStep = "Post-write read-back verification"
                val verified = runCatching { ndef.ndefMessage?.toByteArray() }.getOrNull()
                val matches = verified != null && verified.contentEquals(messageBytes)
                ndef.close()
                if (matches) {
                    steps += "Verified read-back matches ${messageBytes.size} B"
                }
                TagOperationResult(
                    success = matches,
                    outcome = if (matches) TagOperationOutcome.COMPLETE_SUCCESS else TagOperationOutcome.PARTIAL_CONFIGURATION,
                    operationName = operationLabel,
                    preValidationSummary = preCheck,
                    postVerificationSummary = if (matches) {
                        "Post-verify PASS: Read-back matches ${messageBytes.size} bytes."
                    } else {
                        "Post-verify WARN: Write completed, but read-back returned ${verified?.size ?: 0} bytes (expected ${messageBytes.size} B). Re-scan tag to verify state."
                    },
                    message = if (matches) "Authorized NDEF write verified." else "Partial verification: write transmitted but read-back did not match.",
                    completedSteps = steps,
                    failedStep = if (matches) null else currentStep
                )
            }.getOrElse { err ->
                runCatching { ndef.close() }
                val wrote = steps.any { it.startsWith("Transmitted") }
                TagOperationResult(
                    success = false,
                    outcome = if (wrote) TagOperationOutcome.PARTIAL_CONFIGURATION else TagOperationOutcome.FAILED,
                    operationName = operationLabel,
                    preValidationSummary = "NDEF handle acquired.",
                    postVerificationSummary = if (wrote) {
                        "Write was transmitted before RF error during $currentStep. Re-scan tag to inspect final payload."
                    } else {
                        "Operation failed during $currentStep."
                    },
                    message = "Write error: ${err.message ?: "Tag communication lost"}",
                    completedSteps = steps,
                    failedStep = currentStep
                )
            }
        }

        val formatable = NdefFormatable.get(tag)
        if (formatable != null) {
            val steps = mutableListOf<String>()
            var currentStep = "Format via NdefFormatable"
            return runCatching {
                formatable.connect()
                formatable.format(message)
                formatable.close()
                steps += "Formatted tag to NDEF (${messageBytes.size} B)"

                // Post-format verification: reconnect via Ndef to confirm formatted payload read-back
                currentStep = "Post-format NDEF read-back verification"
                val postNdef = Ndef.get(tag)
                val verifiedBytes = if (postNdef != null) {
                    runCatching {
                        postNdef.connect()
                        val readBack = postNdef.ndefMessage?.toByteArray()
                        postNdef.close()
                        readBack
                    }.getOrElse {
                        runCatching { postNdef.close() }
                        null
                    }
                } else null

                val matches = verifiedBytes != null && verifiedBytes.contentEquals(messageBytes)
                if (matches) {
                    steps += "Verified formatted NDEF read-back (${messageBytes.size} B)"
                }

                TagOperationResult(
                    success = matches,
                    outcome = if (matches) TagOperationOutcome.COMPLETE_SUCCESS else TagOperationOutcome.PARTIAL_CONFIGURATION,
                    operationName = "$operationLabel (Format + Verify)",
                    preValidationSummary = "Pre-check: Tag supports NdefFormatable; target payload ${messageBytes.size} B.",
                    postVerificationSummary = if (matches) {
                        "Post-verify PASS: Tag formatted to NDEF and read-back matched ${messageBytes.size} bytes."
                    } else {
                        "Post-verify INCOMPLETE: Format command succeeded, but Android could not confirm post-format NDEF read-back on the same RF session. Re-scan tag to verify."
                    },
                    message = if (matches) "Tag formatted and verified." else "Format completed — re-scan tag to verify NDEF structure.",
                    completedSteps = steps,
                    failedStep = if (matches) null else currentStep
                )
            }.getOrElse { err ->
                runCatching { formatable.close() }
                TagOperationResult(
                    success = false,
                    outcome = if (steps.isNotEmpty()) TagOperationOutcome.PARTIAL_CONFIGURATION else TagOperationOutcome.FAILED,
                    operationName = operationLabel,
                    preValidationSummary = "NdefFormatable handle acquired.",
                    postVerificationSummary = "Format failed during $currentStep.",
                    message = "Format error: ${err.message ?: "Communication error"}",
                    completedSteps = steps,
                    failedStep = currentStep
                )
            }
        }

        return TagOperationResult(
            success = false,
            outcome = TagOperationOutcome.ABORTED_BEFORE_WRITE,
            operationName = operationLabel,
            preValidationSummary = "Pre-check failed: Tag does not expose Ndef or NdefFormatable.",
            postVerificationSummary = "No write attempted.",
            message = "This tag family does not support standard NDEF writing.",
            failedStep = "Pre-check NDEF interface"
        )
    }

    fun formatTagEmpty(tag: Tag): TagOperationResult {
        val emptyRecord = NdefRecord(NdefRecord.TNF_EMPTY, ByteArray(0), ByteArray(0), ByteArray(0))
        return writeNdefMessage(tag, NdefMessage(arrayOf(emptyRecord)), "Format NDEF Tag")
    }

    fun makeReadOnly(tag: Tag): TagOperationResult {
        val ndef = Ndef.get(tag) ?: return TagOperationResult(
            success = false,
            outcome = TagOperationOutcome.ABORTED_BEFORE_WRITE,
            operationName = "Permanent Read-Only Lock",
            preValidationSummary = "Pre-check failed: Tag is not NDEF formatted.",
            postVerificationSummary = "No lock attempted.",
            message = "Tag must expose NDEF before locking.",
            failedStep = "Pre-check NDEF interface"
        )
        val steps = mutableListOf<String>()
        var currentStep = "Pre-check canMakeReadOnly"
        return runCatching {
            ndef.connect()
            val canLock = ndef.canMakeReadOnly()
            val preCheck = "Pre-check: canMakeReadOnly=$canLock, currentlyWritable=${ndef.isWritable}"
            if (!canLock) {
                ndef.close()
                return TagOperationResult(
                    success = false,
                    outcome = TagOperationOutcome.ABORTED_BEFORE_WRITE,
                    operationName = "Permanent Read-Only Lock",
                    preValidationSummary = preCheck,
                    postVerificationSummary = "Lock aborted before any OTP bit change.",
                    message = "Tag does not support NDEF makeReadOnly().",
                    failedStep = currentStep
                )
            }
            steps += "Pre-checked canMakeReadOnly=true"

            currentStep = "Execute Ndef.makeReadOnly()"
            val locked = ndef.makeReadOnly()
            if (locked) steps += "Transmitted permanent read-only lock"

            currentStep = "Post-lock writability check"
            val postWritable = ndef.isWritable
            ndef.close()

            val fullSuccess = locked && !postWritable
            if (fullSuccess) steps += "Verified Ndef.isWritable=false"

            TagOperationResult(
                success = fullSuccess,
                outcome = when {
                    fullSuccess -> TagOperationOutcome.COMPLETE_SUCCESS
                    locked -> TagOperationOutcome.PARTIAL_CONFIGURATION
                    else -> TagOperationOutcome.FAILED
                },
                operationName = "Permanent Read-Only Lock",
                preValidationSummary = preCheck,
                postVerificationSummary = "Post-verify: makeReadOnly=$locked, isWritable=$postWritable. Re-scan in Security Analyzer to confirm individual OTP lock bits.",
                message = if (fullSuccess) "Tag permanently locked to read-only." else "Lock verification incomplete — re-scan tag immediately.",
                completedSteps = steps,
                failedStep = if (fullSuccess) null else currentStep
            )
        }.getOrElse { err ->
            runCatching { ndef.close() }
            val attempted = steps.any { it.startsWith("Transmitted") }
            TagOperationResult(
                success = false,
                outcome = if (attempted) TagOperationOutcome.PARTIAL_CONFIGURATION else TagOperationOutcome.FAILED,
                operationName = "Permanent Read-Only Lock",
                preValidationSummary = "NDEF connection opened.",
                postVerificationSummary = if (attempted) {
                    "PARTIAL RISK: Lock command transmitted before RF error. Re-scan tag in Security Analyzer to inspect OTP lock bits."
                } else {
                    "Lock failed before completion."
                },
                message = "Lock error: ${err.message ?: "Communication error"}",
                completedSteps = steps,
                failedStep = currentStep
            )
        }
    }

    /**
     * Documented NTAG213/215/216 password configuration (owner-authorized only).
     * Delegates to [configureNtagPasswordWithTransceiver] so every page WRITE ACK/NACK
     * and read-back verification step is rigorously checked and unit-tested.
     */
    fun configureNtagPassword(
        tag: Tag,
        passwordHex4Bytes: String,
        packHex2Bytes: String,
        auth0Page: Int,
        protectReads: Boolean
    ): TagOperationResult {
        val nfcA = NfcA.get(tag) ?: return TagOperationResult(
            success = false,
            outcome = TagOperationOutcome.ABORTED_BEFORE_WRITE,
            operationName = "NTAG21x Password Configuration",
            preValidationSummary = "Tag does not support NFC-A.",
            postVerificationSummary = "No write attempted.",
            message = "NTAG21x password configuration requires NFC-A."
        )
        return try {
            nfcA.connect()
            configureNtagPasswordWithTransceiver(
                transceiver = { cmd -> nfcA.transceive(cmd) },
                passwordHex4Bytes = passwordHex4Bytes,
                packHex2Bytes = packHex2Bytes,
                auth0Page = auth0Page,
                protectReads = protectReads
            )
        } catch (err: Exception) {
            TagOperationResult(
                success = false,
                outcome = TagOperationOutcome.FAILED,
                operationName = "NTAG21x Password Configuration",
                preValidationSummary = "NFC-A connect failed.",
                postVerificationSummary = "Aborted before write.",
                message = "Connection error: ${err.message ?: "Tag moved"}"
            )
        } finally {
            runCatching { nfcA.close() }
        }
    }

    /**
     * Step-by-step NTAG21x password configuration with strict ACK/NACK validation on every
     * WRITE (0xA2), immediate abort on failure, partial-state reporting, and dual CFG0+CFG1 verification.
     * Never logs PWD or PACK values.
     */
    fun configureNtagPasswordWithTransceiver(
        transceiver: NfcATransceiver,
        passwordHex4Bytes: String,
        packHex2Bytes: String,
        auth0Page: Int,
        protectReads: Boolean
    ): TagOperationResult {
        val opName = "NTAG21x Password Configuration"
        val pwd = runCatching { HexUtils.hexToBytes(passwordHex4Bytes) }.getOrNull()
        val pack = runCatching { HexUtils.hexToBytes(packHex2Bytes) }.getOrNull()
        if (pwd == null || pwd.size != 4 || pack == null || pack.size != 2) {
            return TagOperationResult(
                success = false,
                outcome = TagOperationOutcome.ABORTED_BEFORE_WRITE,
                operationName = opName,
                preValidationSummary = "Invalid credential length (requires 4-byte PWD and 2-byte PACK).",
                postVerificationSummary = "Aborted prior to RF transceive.",
                message = "Password must be 8 hex chars (4 bytes) and PACK must be 4 hex chars (2 bytes)."
            )
        }

        val completedSteps = mutableListOf<String>()
        var currentStep = "GET_VERSION (0x60)"

        return try {
            val version = transceiver.transceive(byteArrayOf(0x60.toByte()))
            if (version.size != 8 || (version[1].toInt() and 0xFF) != 0x04 || (version[2].toInt() and 0xFF) != 0x04) {
                return TagOperationResult(
                    success = false,
                    outcome = TagOperationOutcome.ABORTED_BEFORE_WRITE,
                    operationName = opName,
                    preValidationSummary = "GET_VERSION did not confirm NXP NTAG21x protocol response.",
                    postVerificationSummary = "Aborted before any EEPROM write.",
                    message = "Confirmed NTAG213/215/216 response required before writing PWD/AUTH0 pages."
                )
            }

            val (cfg0Page, cfg1Page, pwdPage, packPage) = when (version[6].toInt() and 0xFF) {
                0x0F -> intArrayOf(41, 42, 43, 44)
                0x11 -> intArrayOf(131, 132, 133, 134)
                0x13 -> intArrayOf(227, 228, 229, 230)
                else -> return TagOperationResult(
                    success = false,
                    outcome = TagOperationOutcome.ABORTED_BEFORE_WRITE,
                    operationName = opName,
                    preValidationSummary = "Unsupported NTAG storage code 0x${(version[6].toInt() and 0xFF).toString(16).uppercase()}.",
                    postVerificationSummary = "Aborted before write.",
                    message = "Only NTAG213, NTAG215, and NTAG216 are supported."
                )
            }
            completedSteps += "Verified NTAG21x GET_VERSION"

            // Read existing CFG0 + CFG1 BEFORE writing anything to verify CFGLCK=0
            currentStep = "READ CFG0/CFG1 (Pages $cfg0Page/$cfg1Page)"
            val cfgRead = transceiver.transceive(byteArrayOf(0x30.toByte(), cfg0Page.toByte()))
            if (cfgRead.size < 8) {
                return TagOperationResult(
                    success = false,
                    outcome = TagOperationOutcome.ABORTED_BEFORE_WRITE,
                    operationName = opName,
                    preValidationSummary = "Unable to read existing CFG0/CFG1 registers (pages may already require auth).",
                    postVerificationSummary = "Aborted before any write.",
                    message = "Cannot safely update configuration without reading existing CFG0/CFG1.",
                    completedSteps = completedSteps,
                    failedStep = currentStep
                )
            }
            val cfg0 = cfgRead.copyOfRange(0, 4)
            val cfg1 = cfgRead.copyOfRange(4, 8)
            val cfgLocked = (cfg1[0].toInt() and 0x40) != 0
            if (cfgLocked) {
                return TagOperationResult(
                    success = false,
                    outcome = TagOperationOutcome.ABORTED_BEFORE_WRITE,
                    operationName = opName,
                    preValidationSummary = "Pre-check detected CFGLCK=1 on CFG1 (Page $cfg1Page).",
                    postVerificationSummary = "Aborted before any write — configuration pages are permanently locked.",
                    message = "Configuration pages are permanently locked (CFGLCK=1).",
                    completedSteps = completedSteps,
                    failedStep = "Pre-check CFGLCK"
                )
            }
            completedSteps += "Read & validated unlocked CFG0/CFG1"

            val safeAuth0 = auth0Page.coerceIn(4, cfg0Page)
            val preSummary = "Pre-check PASS: NTAG21x unlocked; target AUTH0=Page $safeAuth0, PROT=${if (protectReads) 1 else 0}."

            fun checkedWrite(stepLabel: String, page: Int, b0: Byte, b1: Byte, b2: Byte, b3: Byte): TagOperationResult? {
                currentStep = stepLabel
                val resp = transceiver.transceive(byteArrayOf(0xA2.toByte(), page.toByte(), b0, b1, b2, b3))
                val ack = NtagAckValidator.evaluateWriteResponse(resp)
                if (ack is NtagAckValidator.WriteAckResult.Nack) {
                    val hadWrites = completedSteps.any { it.startsWith("Wrote ") }
                    return TagOperationResult(
                        success = false,
                        outcome = if (hadWrites) TagOperationOutcome.PARTIAL_CONFIGURATION else TagOperationOutcome.FAILED,
                        operationName = opName,
                        preValidationSummary = preSummary,
                        postVerificationSummary = if (hadWrites) {
                            "PARTIAL WRITE STOPPED at $stepLabel (${ack.reason}). Completed: ${completedSteps.joinToString(" -> ")}. Re-scan tag immediately to inspect state."
                        } else {
                            "Write rejected at $stepLabel: ${ack.reason}"
                        },
                        message = if (hadWrites) "Partial configuration occurred — stopped at $stepLabel (${ack.codeHex})." else "Tag rejected $stepLabel (${ack.codeHex}).",
                        completedSteps = completedSteps.toList(),
                        failedStep = "$stepLabel (${ack.codeHex})"
                    )
                }
                completedSteps += "Wrote $stepLabel"
                return null
            }

            // Step 1: Write PWD (write-only register)
            checkedWrite("PWD (Page $pwdPage)", pwdPage, pwd[0], pwd[1], pwd[2], pwd[3])?.let { return it }
            // Step 2: Write PACK (write-only register)
            checkedWrite("PACK (Page $packPage)", packPage, pack[0], pack[1], 0x00, 0x00)?.let { return it }
            // Step 3: Write CFG1 (ACCESS PROT bit) before enabling AUTH0
            val targetAccess = if (protectReads) (cfg1[0].toInt() or 0x80).toByte() else (cfg1[0].toInt() and 0x7F).toByte()
            checkedWrite("CFG1 ACCESS (Page $cfg1Page)", cfg1Page, targetAccess, cfg1[1], cfg1[2], cfg1[3])?.let { return it }
            // Step 4: Write CFG0 (AUTH0) last so protection activates only after PWD/PACK/ACCESS succeed
            checkedWrite("CFG0 AUTH0 (Page $cfg0Page)", cfg0Page, cfg0[0], cfg0[1], cfg0[2], safeAuth0.toByte())?.let { return it }

            // Step 5: When PROT=1 (read protection enabled), authenticate with newly written PWD (0x1B)
            // and verify the returned 2-byte PACK before reading back protected CFG0/CFG1 pages.
            if (protectReads) {
                currentStep = "POST-VERIFY PWD_AUTH (0x1B)"
                val authResp = transceiver.transceive(byteArrayOf(0x1B.toByte(), pwd[0], pwd[1], pwd[2], pwd[3]))
                val packMatches = authResp.size >= 2 && authResp[0] == pack[0] && authResp[1] == pack[1]
                if (!packMatches) {
                    return TagOperationResult(
                        success = false,
                        outcome = TagOperationOutcome.PARTIAL_CONFIGURATION,
                        operationName = opName,
                        preValidationSummary = preSummary,
                        postVerificationSummary = "Post-verify MISMATCH: PWD_AUTH (0x1B) did not return expected 2-byte PACK after enabling PROT=1. Inspect tag carefully.",
                        message = "Configuration written, but PWD_AUTH PACK verification failed.",
                        completedSteps = completedSteps,
                        failedStep = currentStep
                    )
                }
                completedSteps += "Verified PWD_AUTH (0x1B) PACK response"
            }

            // Step 6: Post-operation read-back verification of both CFG0 (AUTH0) and CFG1 (ACCESS PROT)
            currentStep = "POST-VERIFY CFG0/CFG1"
            val verifyBytes = transceiver.transceive(byteArrayOf(0x30.toByte(), cfg0Page.toByte()))
            val verifiedAuth0 = verifyBytes.getOrNull(3)?.toInt()?.and(0xFF)
            val verifiedAccess = verifyBytes.getOrNull(4)?.toInt()?.and(0xFF)
            val auth0Matches = verifiedAuth0 == safeAuth0
            val protMatches = verifiedAccess != null && ((verifiedAccess and 0x80) != 0) == protectReads

            if (auth0Matches && protMatches) {
                completedSteps += "Verified CFG0 AUTH0=$verifiedAuth0 & CFG1 PROT=${if (protectReads) 1 else 0}"
                TagOperationResult(
                    success = true,
                    outcome = TagOperationOutcome.COMPLETE_SUCCESS,
                    operationName = opName,
                    preValidationSummary = preSummary,
                    postVerificationSummary = "Post-verify PASS: AUTH0=Page $verifiedAuth0, PROT=${if (protectReads) 1 else 0}. Credentials were NOT logged or stored.",
                    message = "NTAG21x password configuration completed and verified.",
                    completedSteps = completedSteps
                )
            } else {
                TagOperationResult(
                    success = false,
                    outcome = TagOperationOutcome.PARTIAL_CONFIGURATION,
                    operationName = opName,
                    preValidationSummary = preSummary,
                    postVerificationSummary = "Post-verify MISMATCH: read back AUTH0=$verifiedAuth0 (expected $safeAuth0), ACCESS=0x${verifiedAccess?.toString(16)?.uppercase() ?: "??"}. Inspect tag in Security Analyzer.",
                    message = "Writes completed but configuration register read-back did not match target state.",
                    completedSteps = completedSteps,
                    failedStep = currentStep
                )
            }
        } catch (err: Exception) {
            val hadWrites = completedSteps.any { it.startsWith("Wrote ") }
            TagOperationResult(
                success = false,
                outcome = if (hadWrites) TagOperationOutcome.PARTIAL_CONFIGURATION else TagOperationOutcome.FAILED,
                operationName = opName,
                preValidationSummary = "Stopped during $currentStep.",
                postVerificationSummary = if (hadWrites) {
                    "PARTIAL CONFIGURATION: RF link lost during $currentStep after ${completedSteps.joinToString(", ")}. Re-scan tag before retrying."
                } else {
                    "No EEPROM writes completed before failure: ${err.message ?: "RF I/O error"}"
                },
                message = if (hadWrites) "Partial write: tag moved during $currentStep." else "Write aborted: ${err.message ?: "I/O error"}",
                completedSteps = completedSteps,
                failedStep = currentStep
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
