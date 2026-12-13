package com.example.nfcx.data.preferences

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.nfcXSettingsDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "nfcx_advanced_settings"
)

data class AppSettings(
    val readOnlySafeMode: Boolean = true,
    val encryptLocalHistory: Boolean = true,
    val maskUidInExports: Boolean = false,
    val autoSaveScans: Boolean = true,
    val historyRetentionDays: Int = 30,
    val developerSimulationEnabled: Boolean = true,
    val localTelemetryEnabled: Boolean = false
)

class SettingsRepository(private val context: Context) {

    private object Keys {
        val READ_ONLY_SAFE = booleanPreferencesKey("read_only_safe_mode")
        val ENCRYPT_HISTORY = booleanPreferencesKey("encrypt_local_history")
        val MASK_UID = booleanPreferencesKey("mask_uid_in_exports")
        val AUTO_SAVE = booleanPreferencesKey("auto_save_scans")
        val RETENTION_DAYS = intPreferencesKey("history_retention_days")
        val DEV_SIMULATION = booleanPreferencesKey("dev_simulation_enabled")
        val LOCAL_TELEMETRY = booleanPreferencesKey("local_telemetry_enabled")
    }

    val settingsFlow: Flow<AppSettings> = context.nfcXSettingsDataStore.data.map { prefs ->
        AppSettings(
            readOnlySafeMode = prefs[Keys.READ_ONLY_SAFE] ?: true,
            encryptLocalHistory = prefs[Keys.ENCRYPT_HISTORY] ?: true,
            maskUidInExports = prefs[Keys.MASK_UID] ?: false,
            autoSaveScans = prefs[Keys.AUTO_SAVE] ?: true,
            historyRetentionDays = prefs[Keys.RETENTION_DAYS] ?: 30,
            developerSimulationEnabled = prefs[Keys.DEV_SIMULATION] ?: true,
            localTelemetryEnabled = prefs[Keys.LOCAL_TELEMETRY] ?: false
        )
    }

    suspend fun setReadOnlySafeMode(enabled: Boolean) {
        context.nfcXSettingsDataStore.edit { it[Keys.READ_ONLY_SAFE] = enabled }
    }

    suspend fun setEncryptLocalHistory(enabled: Boolean) {
        context.nfcXSettingsDataStore.edit { it[Keys.ENCRYPT_HISTORY] = enabled }
    }

    suspend fun setMaskUidInExports(enabled: Boolean) {
        context.nfcXSettingsDataStore.edit { it[Keys.MASK_UID] = enabled }
    }

    suspend fun setAutoSaveScans(enabled: Boolean) {
        context.nfcXSettingsDataStore.edit { it[Keys.AUTO_SAVE] = enabled }
    }

    suspend fun setHistoryRetentionDays(days: Int) {
        context.nfcXSettingsDataStore.edit { it[Keys.RETENTION_DAYS] = days.coerceIn(1, 365) }
    }

    suspend fun setDeveloperSimulationEnabled(enabled: Boolean) {
        context.nfcXSettingsDataStore.edit { it[Keys.DEV_SIMULATION] = enabled }
    }

    suspend fun setLocalTelemetryEnabled(enabled: Boolean) {
        context.nfcXSettingsDataStore.edit { it[Keys.LOCAL_TELEMETRY] = enabled }
    }
}
