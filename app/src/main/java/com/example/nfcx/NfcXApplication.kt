package com.example.nfcx

import android.app.Application
import android.content.Context
import com.example.nfcx.data.local.NfcXDatabase
import com.example.nfcx.data.preferences.SettingsRepository
import com.example.nfcx.data.repository.ScanHistoryRepository
import com.example.nfcx.data.telemetry.LocalTelemetryRepository
import com.example.nfcx.data.worker.HistoryRetentionWorker
import com.example.nfcx.domain.engine.DiagnosticsEngine
import com.example.nfcx.domain.engine.MemoryAnalysisEngine
import com.example.nfcx.hardware.ExternalHardwareManager
import com.example.nfcx.nfc.AndroidNfcTagReader
import com.example.nfcx.nfc.AndroidNfcTagWriter
import com.example.nfcx.nfc.ApduEngine
import com.example.nfcx.security.KeystoreCryptoManager
import com.example.nfcx.security.OfflineCrashRecorder
import com.example.nfcx.security.ReportExporter
import java.io.File

/**
 * Clean constructor-injection AppContainer providing all core services and repositories.
 */
class NfcXAppContainer(context: Context) {
    private val appContext = context.applicationContext

    val database: NfcXDatabase by lazy { NfcXDatabase.create(appContext) }
    val cryptoManager: KeystoreCryptoManager by lazy { KeystoreCryptoManager() }
    val reportExporter: ReportExporter by lazy { ReportExporter() }
    val offlineCrashRecorder: OfflineCrashRecorder by lazy {
        OfflineCrashRecorder(File(appContext.filesDir, "crash_reports"))
    }
    val settingsRepository: SettingsRepository by lazy { SettingsRepository(appContext) }
    val scanHistoryRepository: ScanHistoryRepository by lazy {
        ScanHistoryRepository(
            dao = database.scanHistoryDao(),
            cryptoManager = cryptoManager,
            reportExporter = reportExporter
        )
    }
    val telemetryRepository: LocalTelemetryRepository by lazy {
        LocalTelemetryRepository(
            dao = database.diagnosticEventDao(),
            crashRecorder = offlineCrashRecorder
        )
    }
    val diagnosticsEngine: DiagnosticsEngine by lazy { DiagnosticsEngine() }
    val memoryAnalysisEngine: MemoryAnalysisEngine by lazy { MemoryAnalysisEngine() }
    val nfcTagReader: AndroidNfcTagReader by lazy { AndroidNfcTagReader() }
    val nfcTagWriter: AndroidNfcTagWriter by lazy { AndroidNfcTagWriter() }
    val apduEngine: ApduEngine by lazy { ApduEngine() }
    val externalHardwareManager: ExternalHardwareManager by lazy { ExternalHardwareManager(appContext) }
}

class NfcXApplication : Application() {
    lateinit var container: NfcXAppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = NfcXAppContainer(this)
        container.offlineCrashRecorder.installUncaughtHandler()
        HistoryRetentionWorker.schedulePeriodicCleanup(this)
    }
}
