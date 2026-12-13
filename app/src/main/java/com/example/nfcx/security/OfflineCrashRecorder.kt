package com.example.nfcx.security

import com.example.nfcx.data.telemetry.SanitizedCrashEntry
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Local-only offline crash recorder.
 * Stores sanitized exception summaries strictly in app-private storage (filesDir/crash_reports)
 * so users can voluntarily inspect or export diagnostics without any network permission.
 */
class OfflineCrashRecorder(
    private val crashDir: File
) {

    companion object {
        private const val MAX_STORED_CRASHES = 10
        private val UID_HEX_REGEX = Regex("\\b(?:[0-9A-Fa-f]{2}[:\\s-]){3,9}[0-9A-Fa-f]{2}\\b")
        private val SECRET_HINT_REGEX = Regex("(?i)(pwd|pack|passphrase|password|secret|key)\\s*[=:]\\s*[^,\\s\\n]+")

        fun sanitizeText(raw: String): String {
            return raw
                .replace(UID_HEX_REGEX, "[REDACTED_HEX]")
                .replace(SECRET_HINT_REGEX, "$1=[REDACTED]")
                .take(2500)
        }
    }

    fun installUncaughtHandler() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching { recordCrash(thread.name, throwable) }
            previous?.uncaughtException(thread, throwable)
        }
    }

    fun recordCrash(threadName: String, throwable: Throwable): File {
        crashDir.mkdirs()
        val now = System.currentTimeMillis()
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss_SSS", Locale.US).format(Date(now))
        val utc = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US).format(Date(now))
        val type = throwable::class.java.simpleName.ifBlank { "Throwable" }
        val stackSnippet = throwable.stackTrace
            .take(10)
            .joinToString("\n") { "  at ${it.className}.${it.methodName}(${it.fileName ?: "SourceFile"}:${it.lineNumber})" }
        val rawBody = buildString {
            appendLine("Timestamp: $utc")
            appendLine("Thread: $threadName")
            appendLine("Exception: $type")
            appendLine("Message: ${throwable.message ?: "(none)"}")
            appendLine("Stack:")
            appendLine(stackSnippet)
        }
        val file = File(crashDir, "crash_${stamp}.log")
        file.writeText(sanitizeText(rawBody), Charsets.UTF_8)
        pruneOldCrashes()
        return file
    }

    fun listCrashReports(): List<SanitizedCrashEntry> {
        if (!crashDir.exists()) return emptyList()
        return crashDir.listFiles { f -> f.isFile && f.name.endsWith(".log") }
            ?.sortedByDescending { it.lastModified() }
            ?.map { file ->
                val text = runCatching { file.readText(Charsets.UTF_8) }.getOrDefault("")
                val lines = text.lines()
                val utc = lines.firstOrNull { it.startsWith("Timestamp:") }
                    ?.removePrefix("Timestamp:")?.trim() ?: ""
                val exc = lines.firstOrNull { it.startsWith("Exception:") }
                    ?.removePrefix("Exception:")?.trim() ?: "UnknownError"
                SanitizedCrashEntry(
                    fileName = file.name,
                    timestampUtc = utc,
                    exceptionType = exc,
                    sanitizedSummary = text.take(400)
                )
            }
            .orEmpty()
    }

    fun clearCrashReports(): Int {
        if (!crashDir.exists()) return 0
        var removed = 0
        crashDir.listFiles { f -> f.isFile && f.name.endsWith(".log") }?.forEach { file ->
            if (file.delete()) removed++
        }
        return removed
    }

    private fun pruneOldCrashes() {
        val files = crashDir.listFiles { f -> f.isFile && f.name.endsWith(".log") }
            ?.sortedByDescending { it.lastModified() }
            ?: return
        files.drop(MAX_STORED_CRASHES).forEach { it.delete() }
    }
}
