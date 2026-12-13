package com.example.nfcx.data.local

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

/**
 * Strictly local, privacy-preserving operational telemetry event stored in Room.
 * Never stores tag UIDs, NDEF payloads, passwords, or keys.
 */
@Entity(tableName = "diagnostic_events")
data class DiagnosticEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val timestampMillis: Long = System.currentTimeMillis(),
    val eventType: String,   // SCAN, WRITE, READER_PROBE, SESSION_START
    val category: String,    // e.g., ChipFamily name, Write operation name, Reader family
    val outcome: String,     // e.g., CONFIRMED, COMPLETE_SUCCESS, PARTIAL_CONFIGURATION, OPERATIONAL
    val detailTag: String,   // Optional non-PII descriptor (e.g., confidence tier or transport)
    val latencyMs: Long = 0L,
    val isSimulated: Boolean = false
)

@Dao
interface DiagnosticEventDao {
    @Query("SELECT * FROM diagnostic_events ORDER BY timestampMillis DESC LIMIT 500")
    fun observeRecentEvents(): Flow<List<DiagnosticEventEntity>>

    @Query("SELECT * FROM diagnostic_events ORDER BY timestampMillis DESC LIMIT 500")
    suspend fun getRecentEvents(): List<DiagnosticEventEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertEvent(event: DiagnosticEventEntity)

    @Query("DELETE FROM diagnostic_events")
    suspend fun clearAll()
}
