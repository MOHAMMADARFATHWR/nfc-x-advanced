package com.example.nfcx.data.worker

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.example.nfcx.NfcXApplication
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.flow.first

/**
 * Offline WorkManager background job that enforces the user's configured scan history retention policy.
 */
class HistoryRetentionWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? NfcXApplication ?: return Result.success()
        val settings = app.container.settingsRepository.settingsFlow.first()
        val cutoffMillis = System.currentTimeMillis() - TimeUnit.DAYS.toMillis(settings.historyRetentionDays.toLong())
        app.container.scanHistoryRepository.purgeOlderThan(cutoffMillis)
        return Result.success()
    }

    companion object {
        private const val WORK_NAME = "nfcx_history_retention_cleanup"

        fun schedulePeriodicCleanup(context: Context) {
            val request = PeriodicWorkRequestBuilder<HistoryRetentionWorker>(24, TimeUnit.HOURS).build()
            runCatching {
                WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                    WORK_NAME,
                    ExistingPeriodicWorkPolicy.KEEP,
                    request
                )
            }
        }
    }
}
