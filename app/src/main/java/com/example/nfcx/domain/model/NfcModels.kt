package com.example.nfcx.domain.model

import kotlinx.serialization.Serializable

@Serializable
enum class NfcTechnology(val displayName: String, val androidClassName: String) {
    NFC_A("NFC-A (ISO 14443-3A)", "android.nfc.tech.NfcA"),
    NFC_B("NFC-B (ISO 14443-3B)", "android.nfc.tech.NfcB"),
    NFC_F("NFC-F (JIS X 6319-4 / FeliCa)", "android.nfc.tech.NfcF"),
    NFC_V("NFC-V (ISO 15693)", "android.nfc.tech.NfcV"),
    ISO_DEP("ISO-DEP (ISO 14443-4)", "android.nfc.tech.IsoDep"),
    NDEF("NDEF", "android.nfc.tech.Ndef"),
    NDEF_FORMATABLE("NDEF Formatable", "android.nfc.tech.NdefFormatable"),
    MIFARE_CLASSIC("MIFARE Classic", "android.nfc.tech.MifareClassic"),
    MIFARE_ULTRALIGHT("MIFARE Ultralight", "android.nfc.tech.MifareUltralight");

    companion object {
        fun fromAndroidClassName(className: String): NfcTechnology? =
            entries.firstOrNull { it.androidClassName == className }
    }
}

@Serializable
enum class NfcForumTagType(val label: String) {
    TYPE_1("NFC Forum Type 1 (Topaz)"),
    TYPE_2("NFC Forum Type 2 (ISO 14443-3A)"),
    TYPE_3("NFC Forum Type 3 (FeliCa)"),
    TYPE_4("NFC Forum Type 4 (ISO-DEP)"),
    TYPE_5("NFC Forum Type 5 (ISO 15693)"),
    PROPRIETARY_MIFARE_CLASSIC("Proprietary (MIFARE Classic)"),
    UNKNOWN("Unclassified / Proprietary")
}

@Serializable
enum class IdentificationConfidence(val label: String, val scoreRange: String) {
    CONFIRMED("Confirmed", "85–100%"),
    PROBABLE("Probable", "60–84%"),
    LOW_CONFIDENCE("Low Confidence", "30–59%"),
    UNKNOWN("Unknown", "0–29%")
}

@Serializable
enum class ChipFamily(val displayName: String, val totalCapacityBytes: Int?, val pageSizeBytes: Int) {
    NTAG213("NXP NTAG213", 180, 4),
    NTAG215("NXP NTAG215", 540, 4),
    NTAG216("NXP NTAG216", 924, 4),
    NTAG_I2C("NXP NTAG I2C Plus", 1904, 4),
    MIFARE_ULTRALIGHT("MIFARE Ultralight", 64, 4),
    MIFARE_ULTRALIGHT_C("MIFARE Ultralight C", 192, 4),
    MIFARE_ULTRALIGHT_EV1("MIFARE Ultralight EV1 (48B)", 80, 4),
    MIFARE_ULTRALIGHT_EV1_128B("MIFARE Ultralight EV1 (128B)", 164, 4),
    MIFARE_CLASSIC_MINI("MIFARE Classic Mini", 320, 16),
    MIFARE_CLASSIC_1K("MIFARE Classic 1K", 1024, 16),
    MIFARE_CLASSIC_4K("MIFARE Classic 4K", 4096, 16),
    MIFARE_PLUS("MIFARE Plus (SL1/SL3)", 2048, 16),
    MIFARE_DESFIRE_EV1("MIFARE DESFire EV1", 4096, 0),
    MIFARE_DESFIRE_EV2_EV3("MIFARE DESFire EV2 / EV3", 8192, 0),
    FELICA("Sony FeliCa", 2048, 16),
    ISO_15693_SLIX("ISO 15693 / ICODE SLIX", 128, 4),
    ISO_DEP_TYPE4("ISO-DEP Smart Card (Type 4)", null, 0),
    NFC_B_CARD("ISO 14443-3B Transponder", null, 0),
    ISO_14443_B_ISO_DEP("ISO 14443-4B Smart Card (NFC-B + ISO-DEP)", null, 0),
    TOPAZ_TYPE1("Broadcom Topaz (NFC Forum Type 1)", 512, 8),
    UNKNOWN("Unidentified Transponder", null, 4)
}

@Serializable
data class RawTagSnapshot(
    val uidHex: String,
    val techList: List<NfcTechnology>,
    val atqaHex: String? = null,
    val sakHex: String? = null,
    val atsHex: String? = null,
    val getVersionHex: String? = null,
    val nfcBAppDataHex: String? = null,
    val nfcBProtocolInfoHex: String? = null,
    val felicaManufacturerHex: String? = null,
    val felicaSystemCodeHex: String? = null,
    val iso15693DsfIdHex: String? = null,
    val iso15693ResponseFlagsHex: String? = null,
    val iso15693BlockCount: Int? = null,
    val iso15693BlockSize: Int? = null,
    val mifareClassicSectorCount: Int? = null,
    val mifareClassicBlockCount: Int? = null,
    val mifareClassicSizeBytes: Int? = null,
    val mifareUltralightType: Int? = null,
    val ndefRawBytesHex: String? = null,
    val ndefMaxSizeBytes: Int? = null,
    val ndefIsWritable: Boolean? = null,
    val ndefCanMakeReadOnly: Boolean? = null,
    val ndefTypeName: String? = null,
    val readablePages: Map<Int, String> = emptyMap(),
    val unreadablePages: Set<Int> = emptySet(),
    val desfireVersionHex: String? = null,
    val ndefAppSelectable: Boolean? = null,
    val maxTransceiveLengthBytes: Int? = null,
    val timeoutMs: Int? = null,
    val responseTimeMs: Long = 0L,
    val connectionStatus: String = "Connected",
    val readerType: String = "Internal Android NFC",
    val readerName: String = "Built-in NFC Controller",
    val isSimulated: Boolean = false,
    val notes: List<String> = emptyList()
)

@Serializable
data class DetectionSignal(
    val ruleId: String,
    val category: String,
    val weightDelta: Int,
    val isHardwareProof: Boolean = false,
    val isAnomalyWarning: Boolean = false,
    val explanation: String
)

@Serializable
data class ConfidenceBreakdown(
    val baseProtocolPoints: Int = 0,
    val hardwareSignaturePoints: Int = 0,
    val consistencyPoints: Int = 0,
    val anomalyPenaltyPoints: Int = 0,
    val finalScore: Int = 0,
    val hasAnomalyFlags: Boolean = false,
    val signals: List<DetectionSignal> = emptyList()
)

@Serializable
data class ChipIdentification(
    val manufacturer: String,
    val chipFamily: ChipFamily,
    val chipDisplayName: String,
    val forumType: NfcForumTagType,
    val confidence: IdentificationConfidence,
    val confidenceScore: Int,
    val isConfirmedGenuine: Boolean,
    val evidenceReasons: List<String>,
    val atqaHex: String?,
    val sakHex: String?,
    val atsHex: String?,
    val getVersionHex: String?,
    val detectedTechnologies: List<NfcTechnology>,
    val supportedCommands: List<String>,
    val totalCapacityBytes: Int?,
    val accessibleMemoryBytes: Int,
    val decodedProtocolDetails: Map<String, String> = emptyMap(),
    val confidenceBreakdown: ConfidenceBreakdown = ConfidenceBreakdown()
)

@Serializable
enum class MemorySectionType(val label: String) {
    UID_MANUFACTURER("UID / Manufacturer"),
    LOCK_BYTES("Static Lock / Internal"),
    CAPABILITY_CONTAINER("Capability Container"),
    USER_MEMORY("User Data"),
    DYNAMIC_LOCK("Dynamic Lock / RFUI"),
    CONFIG_PAGE("Configuration (AUTH0 / ACCESS)"),
    AUTH_SECRET("Auth Credential (Write-Only)"),
    SECTOR_TRAILER("Sector Trailer / Access Bits"),
    DATA_BLOCK("Data Block")
}

@Serializable
enum class MemoryAccessState(val label: String) {
    READABLE("Readable"),
    WRITABLE("Writable"),
    READ_ONLY("Read-Only"),
    PASSWORD_PROTECTED("Password Protected"),
    PERMANENTLY_LOCKED("Permanently Locked"),
    PROTECTED_UNREADABLE("Protected / Inaccessible"),
    WRITE_ONLY("Write-Only Hardware Register"),
    UNKNOWN("Unavailable")
}

@Serializable
data class MemoryPage(
    val index: Int,
    val byteOffset: Int,
    val hexBytes: String?,
    val asciiPreview: String,
    val sectionType: MemorySectionType,
    val readState: MemoryAccessState,
    val writeState: MemoryAccessState,
    val annotation: String
)

@Serializable
data class MemoryLayout(
    val pageSizeBytes: Int,
    val totalPages: Int,
    val totalCapacityBytes: Int?,
    val accessibleBytes: Int,
    val inaccessiblePagesCount: Int,
    val pages: List<MemoryPage>,
    val lockSummary: String,
    val transparencyNotice: String
)

@Serializable
data class MemoryDiffEntry(
    val pageIndex: Int,
    val byteOffset: Int,
    val baselineHex: String,
    val comparedHex: String,
    val sectionLabel: String,
    val changeSummary: String
)

@Serializable
enum class NdefRecordKind(val label: String) {
    TEXT("Text Record"),
    URI("Website / URI"),
    SMART_POSTER("Smart Poster"),
    WIFI_CONFIG("Wi-Fi Configuration"),
    VCARD_CONTACT("Contact (vCard)"),
    ANDROID_APP("Android App Launch (AAR)"),
    MIME("MIME Media"),
    EXTERNAL("NFC Forum External"),
    EMPTY("Empty Record"),
    UNKNOWN("Unknown / Custom")
}

@Serializable
data class NdefRecordInfo(
    val index: Int,
    val tnf: Int,
    val tnfName: String,
    val typeHex: String,
    val typeString: String,
    val recordKind: NdefRecordKind,
    val decodedPayload: String,
    val languageCode: String? = null,
    val payloadHex: String,
    val payloadSizeBytes: Int,
    val isValid: Boolean,
    val validationNote: String
)

@Serializable
data class NdefSummary(
    val isPresent: Boolean,
    val isWritable: Boolean?,
    val canMakeReadOnly: Boolean?,
    val maxSizeBytes: Int?,
    val usedSizeBytes: Int,
    val rawMessageHex: String?,
    val records: List<NdefRecordInfo>,
    val validationIssues: List<String>
)

@Serializable
enum class DiagnosticSeverity(val label: String) {
    PASS("PASS"),
    INFO("INFO"),
    WARNING("WARN"),
    ERROR("ALERT")
}

@Serializable
data class SecurityFinding(
    val id: String,
    val title: String,
    val severity: DiagnosticSeverity,
    val detail: String
)

@Serializable
enum class NdefWriteCapabilityState(val label: String) {
    WRITABLE("NDEF Writable"),
    NDEF_READ_ONLY("NDEF Read-Only (Not Proven OTP)"),
    UNSUPPORTED_OR_NOT_NDEF("No Writable NDEF Interface"),
    UNKNOWN("NDEF Write Status Unknown")
}

@Serializable
enum class OtpMemoryLockState(val label: String) {
    NONE("OTP Memory Locks Clear"),
    PARTIAL_OTP_LOCK("Partial OTP Hardware Lock"),
    FULL_OTP_LOCK("Full User Memory OTP Locked"),
    UNKNOWN("OTP Lock Pages Unreadable / Unverified"),
    NOT_APPLICABLE("Not Applicable (Key/File Access Model)")
}

@Serializable
enum class ConfigLockState(val label: String) {
    UNLOCKED("Config Unlocked (CFGLCK=0)"),
    PERMANENTLY_LOCKED("Config Permanently Locked (CFGLCK=1)"),
    PROTECTED_UNREADABLE("Config Protected / Unreadable"),
    UNKNOWN("Config Lock Status Unknown"),
    NOT_APPLICABLE("Not Applicable")
}

@Serializable
data class DecodedLockRange(
    val startPage: Int,
    val endPage: Int,
    val source: String,
    val bitLabel: String
) {
    fun containsPage(page: Int): Boolean = page in startPage..endPage
    fun rangeLabel(): String = if (startPage == endPage) "Page $startPage" else "Pages $startPage–$endPage"
}

@Serializable
data class DecodedLockState(
    val staticLockInspected: Boolean = false,
    val dynamicLockInspected: Boolean = false,
    val ccLocked: Boolean = false,
    val lockedRanges: List<DecodedLockRange> = emptyList(),
    val lockedUserPagesCount: Int = 0,
    val totalUserPagesCount: Int = 0,
    val blockLockControls: List<String> = emptyList(),
    val reservedBitsNotes: List<String> = emptyList(),
    val rawStaticLockHex: String? = null,
    val rawDynamicLockHex: String? = null
) {
    val hasAnyVerifiedOtpLock: Boolean
        get() = ccLocked || lockedRanges.isNotEmpty()

    fun isPageOtpLocked(page: Int): Boolean {
        if (page == 3 && ccLocked) return true
        return lockedRanges.any { it.containsPage(page) }
    }
}

@Serializable
data class SecurityAnalysis(
    val overallStatus: String,
    val protectionLevel: String,
    val authRequired: Boolean?,
    val passwordProtectionConfigured: Boolean?,
    val auth0Page: Int?,
    val accessByteHex: String?,
    val readProtectionEnabled: Boolean?,
    val writeProtectionEnabled: Boolean?,
    val configLocked: Boolean?,
    val authLimitAttempts: Int?,
    val staticLockBytesHex: String?,
    val dynamicLockBytesHex: String?,
    val permanentLockDetected: Boolean,
    val configurableLockDetected: Boolean,
    val cryptoCapabilities: List<String>,
    val keyManagementRequirements: String,
    val unavailableMetadata: List<String>,
    val findings: List<SecurityFinding>,
    val ndefWriteState: NdefWriteCapabilityState = NdefWriteCapabilityState.UNKNOWN,
    val otpMemoryLockState: OtpMemoryLockState = OtpMemoryLockState.UNKNOWN,
    val configLockState: ConfigLockState = ConfigLockState.UNKNOWN,
    val decodedLockState: DecodedLockState? = null
)

@Serializable
enum class RecoveryCategory(val label: String) {
    RECOVERABLE_CONFIGURATION("Recoverable Configuration"),
    CREDENTIAL_DEPENDENT_ACCESS("Credential-Dependent Access"),
    IRREVERSIBLE_HARDWARE_CONFIGURATION("Irreversible Hardware Configuration"),
    UNSUPPORTED_RECOVERY("Unsupported Recovery"),
    UNKNOWN_SECURITY_STATUS("Unknown Security Status")
}

@Serializable
enum class CapabilityVerdict(val label: String) {
    POSSIBLE("Possible"),
    REQUIRES_CREDENTIALS("Requires Owner Credentials"),
    IMPOSSIBLE_PERMANENT("Impossible (Permanent / Unsupported)"),
    UNKNOWN("Unverified")
}

@Serializable
data class RecoveryCapabilityItem(
    val capability: String,
    val verdict: CapabilityVerdict,
    val reason: String
)

@Serializable
data class RecoveryPlan(
    val category: RecoveryCategory,
    val headline: String,
    val summary: String,
    val forgottenPasswordGuidance: List<String>,
    val permanentLockAssessment: String,
    val encryptedAccessCardGuidance: List<String>,
    val recommendedNextSteps: List<String>,
    val ethicalSafeguardNotice: String,
    val capabilityMatrix: List<RecoveryCapabilityItem> = emptyList(),
    val migrationRecommendation: String = "",
    val recommendedReplacementChip: String = "",
    val canModifyWithCredentials: Boolean? = null,
    val readableUserBytesEstimate: Int = 0
)

@Serializable
data class DiagnosticRuleResult(
    val ruleId: String,
    val category: String,
    val severity: DiagnosticSeverity,
    val title: String,
    val detail: String,
    val confidenceImpact: Int = 0
)

@Serializable
data class TagScanReport(
    val id: String,
    val timestampMillis: Long,
    val uidHex: String,
    val readerType: String,
    val readerName: String,
    val responseTimeMs: Long,
    val connectionStatus: String,
    val chipIdentification: ChipIdentification,
    val memoryLayout: MemoryLayout,
    val ndefSummary: NdefSummary,
    val securityAnalysis: SecurityAnalysis,
    val recoveryPlan: RecoveryPlan,
    val diagnostics: List<DiagnosticRuleResult>,
    val isSimulated: Boolean = false
)

@Serializable
data class ApduCommandSpec(
    val id: String,
    val name: String,
    val description: String,
    val hexCommand: String,
    val standardReference: String,
    val isReadOnlySafe: Boolean = true
)

@Serializable
data class ApduStatusWord(
    val sw1Hex: String,
    val sw2Hex: String,
    val code: String,
    val meaning: String,
    val isSuccess: Boolean
)

@Serializable
data class ApduExchangeResult(
    val timestampMillis: Long,
    val commandName: String,
    val commandHex: String,
    val claHex: String,
    val insHex: String,
    val p1Hex: String,
    val p2Hex: String,
    val responseDataHex: String,
    val statusWord: ApduStatusWord,
    val responseTimeMs: Long,
    val transportNote: String
)

@Serializable
enum class ReaderConnectionType(val label: String) {
    INTERNAL_NFC("Internal Android NFC"),
    USB_OTG_CCID("USB OTG (CCID)"),
    USB_OTG_SERIAL("USB OTG (UART / CDC)"),
    BLUETOOTH_BLE("Bluetooth / BLE")
}

@Serializable
enum class ReaderCompatibilityStatus(val label: String) {
    DETECTED("Detected (Permission Required)"),
    PERMISSION_GRANTED("Permission Granted"),
    PROTOCOL_INITIALIZED("Protocol Initialized"),
    OPERATIONAL("Operational"),
    NOT_CONNECTED("Not Connected"),
    UNSUPPORTED_ON_HOST("Host Feature Unavailable")
}

@Serializable
data class ExternalReaderInfo(
    val id: String,
    val name: String,
    val modelFamily: String,
    val connectionType: ReaderConnectionType,
    val compatibilityStatus: ReaderCompatibilityStatus,
    val vendorIdHex: String? = null,
    val productIdHex: String? = null,
    val firmwareInfo: String,
    val supportedOperations: List<String>,
    val compatibilityNotes: String,
    val isCurrentlyAttached: Boolean = false
)

@Serializable
data class ProtocolArticle(
    val id: String,
    val category: String,
    val title: String,
    val standardRef: String,
    val summary: String,
    val keyConcepts: List<String>,
    val frameStructure: String,
    val securityNotes: String
)

@Serializable
enum class TagWriteMode(val label: String) {
    TEXT("Text Record"),
    URI("Website / URI"),
    CONTACT_VCARD("Contact (vCard)"),
    WIFI_CONFIG("Wi-Fi Credentials"),
    APP_LAUNCH("App Launch (AAR)"),
    FORMAT_TAG("Format to NDEF"),
    NTAG_PASSWORD("Configure NTAG Password"),
    MAKE_READ_ONLY("Permanent Read-Only Lock")
}

@Serializable
enum class TagOperationOutcome(val label: String) {
    COMPLETE_SUCCESS("Complete Success"),
    PARTIAL_CONFIGURATION("Partial Configuration — Inspect Tag"),
    ABORTED_BEFORE_WRITE("Aborted Before Write"),
    FAILED("Failed")
}

@Serializable
data class TagOperationResult(
    val success: Boolean,
    val outcome: TagOperationOutcome = if (success) TagOperationOutcome.COMPLETE_SUCCESS else TagOperationOutcome.FAILED,
    val operationName: String,
    val preValidationSummary: String,
    val postVerificationSummary: String,
    val message: String,
    val completedSteps: List<String> = emptyList(),
    val failedStep: String? = null,
    val timestampMillis: Long = System.currentTimeMillis()
)
