package com.example.nfcx

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.nfcx.data.local.NfcXDatabase
import com.example.nfcx.data.preferences.SettingsRepository
import com.example.nfcx.data.repository.ScanHistoryRepository
import com.example.nfcx.domain.engine.DiagnosticsEngine
import com.example.nfcx.domain.engine.MemoryAnalysisEngine
import com.example.nfcx.hardware.ExternalHardwareManager
import com.example.nfcx.nfc.AndroidNfcTagReader
import com.example.nfcx.nfc.AndroidNfcTagWriter
import com.example.nfcx.nfc.ApduEngine
import com.example.nfcx.nfc.SimulatedTagProfiles
import com.example.nfcx.security.KeystoreCryptoManager
import com.example.nfcx.security.ReportExporter
import com.example.nfcx.ui.viewmodel.NfcXViewModel
import com.example.nfcx.ui.viewmodel.PendingTagWriteAction
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class RepositoryAndViewModelRobolectricTest {

    private lateinit var context: Context
    private lateinit var db: NfcXDatabase
    private lateinit var repository: ScanHistoryRepository
    private val testDispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
        context = ApplicationProvider.getApplicationContext()
        db = Room.inMemoryDatabaseBuilder(context, NfcXDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        repository = ScanHistoryRepository(
            dao = db.scanHistoryDao(),
            cryptoManager = KeystoreCryptoManager(),
            reportExporter = ReportExporter()
        )
    }

    @After
    fun tearDown() {
        db.close()
        Dispatchers.resetMain()
    }

    @Test
    fun `repository persists encrypted report offline, decrypts cleanly, and purges expired rows`() = runTest {
        val engine = DiagnosticsEngine()
        val oldReport = engine.analyzeSnapshot(
            SimulatedTagProfiles.allProfiles.first { it.id == "sim_ntag213_open" }.snapshot,
            timestampMillis = 1_000L
        )
        val freshReport = engine.analyzeSnapshot(
            SimulatedTagProfiles.allProfiles.first { it.id == "sim_desfire_ev2" }.snapshot,
            timestampMillis = System.currentTimeMillis()
        )

        repository.saveReport(oldReport, encrypt = true)
        repository.saveReport(freshReport, encrypt = true)

        val entities = repository.observeHistoryEntities().first()
        assertEquals(2, entities.size)
        assertTrue(entities.all { it.isEncrypted })

        val loaded = repository.loadReportById(freshReport.id).getOrThrow()
        assertEquals(freshReport.uidHex, loaded.uidHex)
        assertEquals(freshReport.chipIdentification.chipFamily, loaded.chipIdentification.chipFamily)

        val purged = repository.purgeOlderThan(System.currentTimeMillis() - 60_000L)
        assertEquals(1, purged)
        assertEquals(1, repository.observeHistoryEntities().first().size)
    }

    @Test
    fun `hardware HAL reports external reader catalog and permission state without crashing`() {
        val hal = ExternalHardwareManager(context)
        val catalog = hal.inspectHardwareCatalog()
        assertTrue(catalog.any { it.name.contains("ACR122U") })
        assertTrue(catalog.any { it.name.contains("ACR1252U") })
        assertTrue(catalog.any { it.name.contains("PN532") })
        assertTrue(catalog.any { it.name.contains("Proxmark3") })
        assertTrue(catalog.any { it.name.contains("CCID") })
        assertTrue(catalog.any { it.name.contains("Bluetooth") })
    }

    @Test
    fun `viewmodel enforces read-only gate and loads simulated tags and APDU responses`() = runTest {
        val vm = NfcXViewModel(
            historyRepository = repository,
            settingsRepository = SettingsRepository(context),
            diagnosticsEngine = DiagnosticsEngine(),
            memoryAnalysisEngine = MemoryAnalysisEngine(),
            nfcTagReader = AndroidNfcTagReader(),
            nfcTagWriter = AndroidNfcTagWriter(),
            apduEngine = ApduEngine(),
            hardwareManager = ExternalHardwareManager(context),
            reportExporter = ReportExporter(),
            cryptoManager = KeystoreCryptoManager()
        )
        advanceUntilIdle()

        // Default read-only mode blocks arming write operations
        vm.armWriteOperation(PendingTagWriteAction.WriteText("Hello"))
        advanceUntilIdle()
        assertNull(vm.uiState.value.pendingWriteAction)

        // Loading simulated tag populates active report offline
        vm.loadSimulatedProfile("sim_ntag215_pwd")
        advanceUntilIdle()
        assertNotNull(vm.uiState.value.activeReport)
        assertEquals("04:A3:4F:2C:5E:80:19", vm.uiState.value.activeReport?.uidHex)

        // Safe APDU inspection appends decoded exchange
        vm.executeSafeApdu("Select NDEF", "00 A4 04 00 07 D2 76 00 00 85 01 01 00", allowSimulationFallback = true)
        advanceUntilIdle()
        assertTrue(vm.uiState.value.apduLog.isNotEmpty())
        assertEquals("9000", vm.uiState.value.apduLog.first().statusWord.code)
    }
}
