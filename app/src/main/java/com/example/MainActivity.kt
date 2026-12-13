package com.example

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbManager
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.core.content.FileProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.nfcx.NfcXApplication
import com.example.nfcx.ui.NfcXAppShell
import com.example.nfcx.ui.viewmodel.NfcHardwareAvailability
import com.example.nfcx.ui.viewmodel.NfcXViewModel
import com.example.ui.theme.NfcXAdvancedTheme

class MainActivity : ComponentActivity() {

    private var nfcAdapter: NfcAdapter? = null

    private val viewModel: NfcXViewModel by viewModels {
        NfcXViewModel.Factory((application as NfcXApplication).container)
    }

    private val importJsonLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            runCatching {
                contentResolver.openInputStream(uri)?.use { stream ->
                    val bytes = stream.readBytes()
                    if (bytes.size > 512 * 1024) {
                        viewModel.importJsonReport("") // Triggers rejection message
                    } else {
                        viewModel.importJsonReport(bytes.toString(Charsets.UTF_8))
                    }
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        nfcAdapter = NfcAdapter.getDefaultAdapter(this)
        updateNfcHardwareState()
        handleIncomingIntent(intent)

        val container = (application as NfcXApplication).container

        setContent {
            val uiState by viewModel.uiState.collectAsStateWithLifecycle()

            LaunchedEffect(uiState.lastExportedFile) {
                val exported = uiState.lastExportedFile ?: return@LaunchedEffect
                val (file, format) = exported
                runCatching {
                    val uri = FileProvider.getUriForFile(
                        this@MainActivity,
                        "${applicationContext.packageName}.fileprovider",
                        file
                    )
                    val shareIntent = Intent(Intent.ACTION_SEND).apply {
                        type = format.mimeType
                        putExtra(Intent.EXTRA_STREAM, uri)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                    startActivity(Intent.createChooser(shareIntent, "Share NFC-X Diagnostic Report"))
                }
                viewModel.clearLastExportedFile()
            }

            NfcXAdvancedTheme {
                NfcXAppShell(
                    viewModel = viewModel,
                    apduEngine = container.apduEngine,
                    onOpenNfcSettings = {
                        runCatching { startActivity(Intent(Settings.ACTION_NFC_SETTINGS)) }
                    },
                    onRequestUsbPermissions = {
                        requestAttachedUsbReaderPermissions()
                    },
                    onRequestImportJson = {
                        importJsonLauncher.launch(arrayOf("application/json", "text/plain"))
                    }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        updateNfcHardwareState()
        enableNfcReaderMode()
        viewModel.refreshExternalHardware()
    }

    override fun onPause() {
        super.onPause()
        disableNfcReaderMode()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun updateNfcHardwareState() {
        val adapter = nfcAdapter
        val state = when {
            adapter == null -> NfcHardwareAvailability.UNAVAILABLE
            !adapter.isEnabled -> NfcHardwareAvailability.DISABLED
            else -> NfcHardwareAvailability.READY
        }
        viewModel.updateNfcAvailability(state)
    }

    private fun enableNfcReaderMode() {
        val adapter = nfcAdapter ?: return
        if (!adapter.isEnabled) return
        val flags = NfcAdapter.FLAG_READER_NFC_A or
            NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_NFC_F or
            NfcAdapter.FLAG_READER_NFC_V
        runCatching {
            adapter.enableReaderMode(
                this,
                { tag -> viewModel.onLiveNfcTagDiscovered(tag) },
                flags,
                null
            )
        }
    }

    private fun disableNfcReaderMode() {
        runCatching { nfcAdapter?.disableReaderMode(this) }
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            NfcAdapter.ACTION_TECH_DISCOVERED,
            NfcAdapter.ACTION_TAG_DISCOVERED,
            NfcAdapter.ACTION_NDEF_DISCOVERED -> {
                val tag: Tag? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(NfcAdapter.EXTRA_TAG, Tag::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(NfcAdapter.EXTRA_TAG)
                }
                if (tag != null) {
                    viewModel.onLiveNfcTagDiscovered(tag)
                }
            }
            UsbManager.ACTION_USB_DEVICE_ATTACHED -> {
                viewModel.refreshExternalHardware()
            }
        }
    }

    private fun requestAttachedUsbReaderPermissions() {
        val container = (application as NfcXApplication).container
        val usbManager = getSystemService(Context.USB_SERVICE) as? UsbManager ?: return
        val attached = container.externalHardwareManager.getAttachedUsbDevices()
        val pendingFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE
        } else {
            0
        }
        val pi = PendingIntent.getBroadcast(
            this,
            0,
            Intent("com.example.nfcx.USB_PERMISSION"),
            pendingFlags
        )
        attached.forEach { device ->
            if (!usbManager.hasPermission(device)) {
                runCatching { usbManager.requestPermission(device, pi) }
            }
        }
        viewModel.refreshExternalHardware()
    }
}
