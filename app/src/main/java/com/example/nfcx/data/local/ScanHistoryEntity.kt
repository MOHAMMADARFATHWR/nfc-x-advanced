package com.example.nfcx.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

/**
 * Local Room entity storing encrypted TagScanReport JSON along with non-sensitive summary columns.
 * Passwords, secret keys, and authentication credentials are NEVER stored in scan history.
 */
@Entity(tableName = "scan_history")
data class ScanHistoryEntity(
    @PrimaryKey val id: String,
    val timestampMillis: Long,
    val uidDisplay: String,
    val chipDisplayName: String,
    val technologySummary: String,
    val confidenceLabel: String,
    val accessibleMemorySummary: String,
    val ndefSummaryText: String,
    val securitySummaryText: String,
    val readerType: String,
    val diagnosticsPassCount: Int,
    val diagnosticsTotalCount: Int,
    val isSimulated: Boolean,
    val isEncrypted: Boolean,
    val payloadData: String,
    val ivBase64: String
)
