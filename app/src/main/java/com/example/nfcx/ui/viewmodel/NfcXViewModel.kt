package com.example.nfcx.ui.viewmodel

import android.content.Context
import android.nfc.Tag
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.nfcx.data.local.ScanHistoryEntity
import com.example.nfcx.data.preferences.AppSettings
import com.example.nfcx.data.preferences.SettingsRepository
import com.example.nfcx.data.repository.ScanHistoryRepository
import com.example.nfcx.data.telemetry.LocalTelemetryRepository
import com.example.nfcx.data.telemetry.OfflineTelemetrySummary
import com.example.nfcx.domain.engine.DiagnosticsEngine
import com.example.nfcx.domain.engine.MemoryAnalysisEngine
import com.example.nfcx.domain.model.ApduExchangeResult
import com.example.nfcx.domain.model.ExternalReaderInfo
import com.example.nfcx.domain.model.MemoryDiffEntry
import com.example.nfcx.domain.model.TagOperationResult
import com.example.nfcx.domain.model.TagScanReport
import com.example.nfcx.domain.model.TagWriteMode
import com.example.nfcx.hardware.ExternalHardwareManager
import com.example.nfcx.nfc.AndroidNfcTagReader
import com.example.nfcx.nfc.AndroidNfcTagWriter
import com.example.nfcx.nfc.ApduEngine
import com.example.nfcx.nfc.SimulatedTagProfiles
import com.example.nfcx.NfcXAppContainer
import com.example.nfcx.security.KeystoreCryptoManager
import com.example.nfcx.security.ReportExporter
import java.io.File
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class NfcHardwareAvailability(val label: String) {
    READY("NFC Hardware Active"),
    DISABLED("NFC Disabled in System Settings"),
    UNAVAILABLE("No Built-in NFC Radio Detected")
}

sealed interface PendingTagWriteAction {
    val label: String
    data class WriteText(val text: String) : PendingTagWriteAction {
        override val label = "Write NDEF Text Record"
    }
    data class WriteUri(val url: String) : PendingTagWriteAction {
        override val label = "Write Website / URI Record"
    }
    data class WriteContact(val name: String, val phone: String, val email: String) : PendingTagWriteAction {
        override val label = "Write Contact (vCard) Record"
    }
    data class WriteWifi(val ssid: String, val passphrase: String, val isOpen: Boolean) : PendingTagWriteAction {
        override val label = "Write Wi-Fi Configuration Record"
    }
    data class WriteAppLaunch(val packageName: String) : PendingTagWriteAction {
        override val label = "Write Android App Launch Record"
    }
    data object FormatEmpty : PendingTagWriteAction {
        override val label = "Format Tag to Empty NDEF"
    }
    data class ConfigureNtagPassword(
        val pwdHex: String,
        val packHex: String,
        val auth0Page: Int,
        val protectReads: Boolean
    ) : PendingTagWriteAction {
        override val label = "Configure NTAG21x Password"
    }
    data object MakeReadOnly : PendingTagWriteAction {
        override val label = "Permanent Read-Only Lock"
    }
}

data class NfcXUiState(
    val nfcAvailability: NfcHardwareAvailability = NfcHardwareAvailability.UNAVAILABLE,
    val isScanningActive: Boolean = true,
    val isBusy: Boolean = false,
    val activeReport: TagScanReport? = null,
    val comparisonReport: TagScanReport? = null,
    val memoryDiffs: List<MemoryDiffEntry> = emptyList(),
    val historyItems: List<ScanHistoryEntity> = emptyList(),
    val totalScansCount: Int = 0,
    val externalReaders: List<ExternalReaderInfo> = emptyList(),
    val usbHostSupported: Boolean = false,
    val bluetoothPermissionGranted: Boolean = false,
    val apduLog: List<ApduExchangeResult> = emptyList(),
    val pendingWriteAction: PendingTagWriteAction? = null,
    val lastOperationResult: TagOperationResult? = null,
    val selectedWriteMode: TagWriteMode = TagWriteMode.TEXT,
    val settings: AppSettings = AppSettings(),
    val telemetrySummary: OfflineTelemetrySummary = OfflineTelemetrySummary(),
    val keystoreHardwareBacked: Boolean = false,
    val statusBannerMessage: String? = null,
    val lastExportedFile: Pair<File, ReportExporter.ExportFormat>? = null
)

class NfcXViewModel(
    private val historyRepository: ScanHistoryRepository,
    private val settingsRepository: SettingsRepository,
    private val diagnosticsEngine: DiagnosticsEngine,
    private val memoryAnalysisEngine: MemoryAnalysisEngine,
    private val nfcTagReader: AndroidNfcTagReader,
    private val nfcTagWriter: AndroidNfcTagWriter,
    private val apduEngine: ApduEngine,
    private val hardwareManager: ExternalHardwareManager,
    private val reportExporter: ReportExporter,
    private val cryptoManager: KeystoreCryptoManager,
    private val telemetryRepository: LocalTelemetryRepository? = null
) : ViewModel() {

    private val _uiState = MutableStateFlow(
        NfcXUiState(
            usbHostSupported = hardwareManager.hasUsbHostFeature(),
            bluetoothPermissionGranted = hardwareManager.hasBluetoothPermission(),
            keystoreHardwareBacked = cryptoManager.isAndroidKeystoreAvailable
        )
    )
    val uiState: StateFlow<NfcXUiState> = _uiState.asStateFlow()

    @Volatile
    private var lastLiveTag: Tag? = null

    @Volatile
    private var sessionRecorded = false

    init {
        viewModelScope.launch {
            settingsRepository.settingsFlow.collect { settings ->
                _uiState.update { it.copy(settings = settings) }
                if (!sessionRecorded && settings.localTelemetryEnabled) {
                    sessionRecorded = true
                    withContext(Dispatchers.IO) {
                        telemetryRepository?.recordSessionStart(enabled = true)
                    }
                }
            }
        }
        viewModelScope.launch {
            historyRepository.observeHistoryEntities().collect { items ->
                _uiState.update { it.copy(historyItems = items, totalScansCount = items.size) }
            }
        }
        telemetryRepository?.let { repo ->
            viewModelScope.launch {
                repo.observeSummary().collect { summary ->
                    _uiState.update { it.copy(telemetrySummary = summary) }
                }
            }
        }
        refreshExternalHardware()
    }

    fun updateNfcAvailability(availability: NfcHardwareAvailability) {
        _uiState.update { it.copy(nfcAvailability = availability) }
    }

    fun setScanningActive(active: Boolean) {
        _uiState.update { it.copy(isScanningActive = active) }
    }

    fun clearStatusBanner() {
        _uiState.update { it.copy(statusBannerMessage = null) }
    }

    fun clearLastExportedFile() {
        _uiState.update { it.copy(lastExportedFile = null) }
    }

    fun onLiveNfcTagDiscovered(tag: Tag) {
        lastLiveTag = tag
        val pending = _uiState.value.pendingWriteAction
        val settings = _uiState.value.settings

        if (pending != null && !settings.readOnlySafeMode) {
            executePendingWriteOnTag(tag, pending)
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, statusBannerMessage = "Reading NFC transponder...") }
            val report = withContext(Dispatchers.IO) {
                val snapshot = nfcTagReader.inspectTag(tag)
                diagnosticsEngine.analyzeSnapshot(snapshot)
            }
            applyNewReport(report, saveToHistory = settings.autoSaveScans, encrypt = settings.encryptLocalHistory)
            _uiState.update {
                it.copy(
                    isBusy = false,
                    statusBannerMessage = "Scanned ${report.chipIdentification.chipDisplayName} (${report.responseTimeMs} ms)"
                )
            }
        }
    }

    fun loadSimulatedProfile(profileId: String) {
        val profile = SimulatedTagProfiles.allProfiles.firstOrNull { it.id == profileId } ?: return
        viewModelScope.launch {
            val report = diagnosticsEngine.analyzeSnapshot(profile.snapshot)
            val settings = _uiState.value.settings
            applyNewReport(report, saveToHistory = settings.autoSaveScans, encrypt = settings.encryptLocalHistory)
            _uiState.update {
                it.copy(statusBannerMessage = "Loaded DEV SIMULATION: ${profile.title}")
            }
        }
    }

    private suspend fun applyNewReport(report: TagScanReport, saveToHistory: Boolean, encrypt: Boolean) {
        val telemetryOn = _uiState.value.settings.localTelemetryEnabled
        withContext(Dispatchers.IO) {
            if (saveToHistory) {
                historyRepository.saveReport(report, encrypt = encrypt)
            }
            telemetryRepository?.recordScan(report, enabled = telemetryOn)
        }
        val currentBaseline = _uiState.value.comparisonReport
        val diffs = if (currentBaseline != null) {
            memoryAnalysisEngine.compareLayouts(currentBaseline.memoryLayout, report.memoryLayout)
        } else emptyList()

        _uiState.update {
            it.copy(
                activeReport = report,
                memoryDiffs = diffs
            )
        }
    }

    fun loadReportFromHistory(id: String) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) { historyRepository.loadReportById(id) }
            res.onSuccess { loaded ->
                val comp = _uiState.value.comparisonReport
                val diffs = comp?.let { memoryAnalysisEngine.compareLayouts(it.memoryLayout, loaded.memoryLayout) }.orEmpty()
                _uiState.update {
                    it.copy(
                        activeReport = loaded,
                        memoryDiffs = diffs,
                        statusBannerMessage = "Loaded ${loaded.chipIdentification.chipDisplayName} from encrypted history."
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(statusBannerMessage = "Unable to decrypt history item: ${err.message}")
                }
            }
        }
    }

    fun setComparisonReportFromHistory(id: String) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) { historyRepository.loadReportById(id) }
            res.onSuccess { baseline ->
                val active = _uiState.value.activeReport
                val diffs = if (active != null) {
                    memoryAnalysisEngine.compareLayouts(baseline.memoryLayout, active.memoryLayout)
                } else emptyList()
                _uiState.update {
                    it.copy(
                        comparisonReport = baseline,
                        memoryDiffs = diffs,
                        statusBannerMessage = "Set comparison baseline: ${baseline.chipIdentification.chipDisplayName} (${diffs.size} page diff(s))."
                    )
                }
            }
        }
    }

    fun clearComparison() {
        _uiState.update { it.copy(comparisonReport = null, memoryDiffs = emptyList()) }
    }

    fun deleteHistoryItem(id: String) {
        viewModelScope.launch(Dispatchers.IO) {
            historyRepository.deleteById(id)
        }
    }

    fun clearAllHistory() {
        viewModelScope.launch(Dispatchers.IO) {
            historyRepository.deleteAll()
            _uiState.update { it.copy(statusBannerMessage = "Cleared all local scan history.") }
        }
    }

    fun purgeExpiredHistoryNow() {
        viewModelScope.launch(Dispatchers.IO) {
            val days = _uiState.value.settings.historyRetentionDays.toLong()
            val cutoff = System.currentTimeMillis() - TimeUnit.DAYS.toMillis(days)
            val removed = historyRepository.purgeOlderThan(cutoff)
            _uiState.update { it.copy(statusBannerMessage = "Retention cleanup removed $removed expired scan(s).") }
        }
    }

    fun armWriteOperation(action: PendingTagWriteAction) {
        if (_uiState.value.settings.readOnlySafeMode) {
            _uiState.update {
                it.copy(statusBannerMessage = "Disable Read-Only Safe Mode before arming an authorized tag write.")
            }
            return
        }
        _uiState.update {
            it.copy(
                pendingWriteAction = action,
                statusBannerMessage = "Armed: ${action.label}. Hold your authorized NFC tag against the antenna."
            )
        }
    }

    fun cancelPendingWriteOperation() {
        _uiState.update {
            it.copy(pendingWriteAction = null, statusBannerMessage = "Pending tag write cancelled.")
        }
    }

    fun selectWriteMode(mode: TagWriteMode) {
        _uiState.update { it.copy(selectedWriteMode = mode) }
    }

    private fun executePendingWriteOnTag(tag: Tag, action: PendingTagWriteAction) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, statusBannerMessage = "Executing ${action.label}...") }
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    when (action) {
                        is PendingTagWriteAction.WriteText ->
                            nfcTagWriter.writeNdefMessage(tag, nfcTagWriter.buildTextMessage(action.text), action.label)
                        is PendingTagWriteAction.WriteUri ->
                            nfcTagWriter.writeNdefMessage(tag, nfcTagWriter.buildUriMessage(action.url), action.label)
                        is PendingTagWriteAction.WriteContact ->
                            nfcTagWriter.writeNdefMessage(tag, nfcTagWriter.buildContactVCardMessage(action.name, action.phone, action.email), action.label)
                        is PendingTagWriteAction.WriteWifi ->
                            nfcTagWriter.writeNdefMessage(tag, nfcTagWriter.buildWifiConfigMessage(action.ssid, action.passphrase, action.isOpen), action.label)
                        is PendingTagWriteAction.WriteAppLaunch ->
                            nfcTagWriter.writeNdefMessage(tag, nfcTagWriter.buildAppLaunchMessage(action.packageName), action.label)
                        PendingTagWriteAction.FormatEmpty ->
                            nfcTagWriter.formatTagEmpty(tag)
                        is PendingTagWriteAction.ConfigureNtagPassword ->
                            nfcTagWriter.configureNtagPassword(tag, action.pwdHex, action.packHex, action.auth0Page, action.protectReads)
                        PendingTagWriteAction.MakeReadOnly ->
                            nfcTagWriter.makeReadOnly(tag)
                    }
                }.getOrElse { err ->
                    TagOperationResult(
                        success = false,
                        operationName = action.label,
                        preValidationSummary = "Validation error.",
                        postVerificationSummary = "Not executed.",
                        message = err.message ?: "Operation failed."
                    )
                }
            }
            // Re-read tag after operation to refresh telemetry
            val refreshed = withContext(Dispatchers.IO) {
                telemetryRepository?.recordWriteOutcome(result, enabled = _uiState.value.settings.localTelemetryEnabled)
                runCatching { diagnosticsEngine.analyzeSnapshot(nfcTagReader.inspectTag(tag)) }.getOrNull()
            }
            _uiState.update { state ->
                state.copy(
                    isBusy = false,
                    pendingWriteAction = null,
                    lastOperationResult = result,
                    activeReport = refreshed ?: state.activeReport,
                    statusBannerMessage = result.message
                )
            }
        }
    }

    fun executeSafeApdu(commandName: String, hexCommand: String, allowSimulationFallback: Boolean) {
        viewModelScope.launch {
            val tag = lastLiveTag
            val result = withContext(Dispatchers.IO) {
                if (tag != null) {
                    apduEngine.transceiveOverIsoDep(tag, commandName, hexCommand)
                } else if (allowSimulationFallback && _uiState.value.settings.developerSimulationEnabled) {
                    apduEngine.simulateDocumentedResponse(commandName, hexCommand)
                } else {
                    Result.failure(IllegalStateException("Hold an ISO-DEP (Type 4) tag to the NFC antenna or enable Dev Simulation."))
                }
            }
            result.onSuccess { exchange ->
                _uiState.update { state ->
                    state.copy(
                        apduLog = (listOf(exchange) + state.apduLog).take(30),
                        statusBannerMessage = "APDU SW=${exchange.statusWord.code}: ${exchange.statusWord.meaning}"
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(statusBannerMessage = err.message ?: "APDU execution blocked or failed.")
                }
            }
        }
    }

    fun clearApduLog() {
        _uiState.update { it.copy(apduLog = emptyList()) }
    }

    fun refreshExternalHardware() {
        viewModelScope.launch {
            val readers = withContext(Dispatchers.IO) { hardwareManager.inspectHardwareCatalog() }
            _uiState.update {
                it.copy(
                    externalReaders = readers,
                    usbHostSupported = hardwareManager.hasUsbHostFeature(),
                    bluetoothPermissionGranted = hardwareManager.hasBluetoothPermission()
                )
            }
        }
    }

    fun probeExternalReader(readerId: String) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, statusBannerMessage = "Initializing external reader protocol...") }
            val probe = withContext(Dispatchers.IO) { hardwareManager.probeAttachedReader(readerId) }
            val readers = withContext(Dispatchers.IO) { hardwareManager.inspectHardwareCatalog() }
            val matchedFamily = readers.firstOrNull { it.id == readerId }?.modelFamily ?: "EXTERNAL_READER"
            withContext(Dispatchers.IO) {
                telemetryRepository?.recordReaderProbe(
                    readerFamily = matchedFamily,
                    status = probe.status,
                    enabled = _uiState.value.settings.localTelemetryEnabled
                )
            }
            _uiState.update {
                it.copy(
                    isBusy = false,
                    externalReaders = readers,
                    statusBannerMessage = "${probe.status.label}: ${probe.diagnosticMessage}"
                )
            }
        }
    }

    fun exportActiveReport(context: Context, format: ReportExporter.ExportFormat) {
        val report = _uiState.value.activeReport
        if (report == null) {
            _uiState.update { it.copy(statusBannerMessage = "Scan or load a tag report before exporting.") }
            return
        }
        viewModelScope.launch {
            val maskUid = _uiState.value.settings.maskUidInExports
            val res = withContext(Dispatchers.IO) {
                reportExporter.writeExportFile(context, report, format, maskUid)
            }
            res.onSuccess { file ->
                _uiState.update {
                    it.copy(
                        lastExportedFile = file to format,
                        statusBannerMessage = "Exported sanitized ${format.name} report: ${file.name}"
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(statusBannerMessage = "Export failed: ${err.message}")
                }
            }
        }
    }

    fun importJsonReport(rawJson: String) {
        viewModelScope.launch {
            val encrypt = _uiState.value.settings.encryptLocalHistory
            val res = withContext(Dispatchers.IO) {
                historyRepository.importValidatedJsonReport(rawJson, encrypt = encrypt)
            }
            res.onSuccess { imported ->
                _uiState.update {
                    it.copy(
                        activeReport = imported,
                        statusBannerMessage = "Validated & imported report: ${imported.chipIdentification.chipDisplayName}"
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(statusBannerMessage = "Import rejected: ${err.message}")
                }
            }
        }
    }

    // Settings mutations
    fun toggleReadOnlySafeMode(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepository.setReadOnlySafeMode(enabled)
            if (enabled) {
                _uiState.update { it.copy(pendingWriteAction = null) }
            }
        }
    }

    fun toggleEncryptLocalHistory(enabled: Boolean) {
        viewModelScope.launch { settingsRepository.setEncryptLocalHistory(enabled) }
    }

    fun toggleMaskUidInExports(enabled: Boolean) {
        viewModelScope.launch { settingsRepository.setMaskUidInExports(enabled) }
    }

    fun toggleAutoSaveScans(enabled: Boolean) {
        viewModelScope.launch { settingsRepository.setAutoSaveScans(enabled) }
    }

    fun setRetentionDays(days: Int) {
        viewModelScope.launch { settingsRepository.setHistoryRetentionDays(days) }
    }

    fun toggleDeveloperSimulation(enabled: Boolean) {
        viewModelScope.launch { settingsRepository.setDeveloperSimulationEnabled(enabled) }
    }

    fun toggleLocalTelemetry(enabled: Boolean) {
        viewModelScope.launch { settingsRepository.setLocalTelemetryEnabled(enabled) }
    }

    fun exportLocalTelemetry(context: Context) {
        val repo = telemetryRepository ?: return
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) { repo.exportTelemetryJson(context) }
            res.onSuccess { file ->
                _uiState.update {
                    it.copy(
                        lastExportedFile = file to ReportExporter.ExportFormat.JSON,
                        statusBannerMessage = "Exported offline telemetry & crash bundle: ${file.name}"
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(statusBannerMessage = "Telemetry export failed: ${err.message}")
                }
            }
        }
    }

    fun clearLocalTelemetryAndCrashes() {
        val repo = telemetryRepository ?: return
        viewModelScope.launch {
            withContext(Dispatchers.IO) { repo.clearAllTelemetryAndCrashes() }
            _uiState.update {
                it.copy(statusBannerMessage = "Cleared all local telemetry events and crash logs.")
            }
        }
    }

    class Factory(private val container: NfcXAppContainer) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return NfcXViewModel(
                historyRepository = container.scanHistoryRepository,
                settingsRepository = container.settingsRepository,
                diagnosticsEngine = container.diagnosticsEngine,
                memoryAnalysisEngine = container.memoryAnalysisEngine,
                nfcTagReader = container.nfcTagReader,
                nfcTagWriter = container.nfcTagWriter,
                apduEngine = container.apduEngine,
                hardwareManager = container.externalHardwareManager,
                reportExporter = container.reportExporter,
                cryptoManager = container.cryptoManager,
                telemetryRepository = container.telemetryRepository
            ) as T
        }
    }
}
