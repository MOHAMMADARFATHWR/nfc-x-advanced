package com.example.nfcx.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [ScanHistoryEntity::class],
    version = 1,
    exportSchema = false
)
abstract class NfcXDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao

    companion object {
        fun create(context: Context): NfcXDatabase = Room.databaseBuilder(
            context.applicationContext,
            NfcXDatabase::class.java,
            "nfcx_advanced_local.db"
        ).fallbackToDestructiveMigration(dropAllTables = true).build()
    }
}
