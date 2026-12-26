package com.juan.apkdecode

import android.content.Context
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.util.concurrent.atomic.AtomicBoolean

/**
 * "Fix it and expose things" — if this app is going to crash for a reason not already caught and
 * shown on-screen, the next best thing is to make sure the crash itself is never silent. This
 * installs a process-wide uncaught-exception handler that writes the full stack trace to a file
 * in private app storage *before* the normal crash/"app has stopped" behaviour continues, and the
 * app shows that file's contents at the top of the screen the next time it starts. Without this,
 * an Error (OutOfMemoryError, StackOverflowError) thrown anywhere — including on a background
 * thread, where a plain try/catch(Exception) in MainActivity would not even see it — would just
 * silently kill the process with nothing for the user to go on.
 */
object CrashLog {
    private const val FILE_NAME = "last_crash.txt"
    private val installed = AtomicBoolean(false)

    fun install(context: Context) {
        if (!installed.compareAndSet(false, true)) return
        val appContext = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                write(appContext, throwable, thread.name)
            } catch (_: Throwable) {
                // Writing the crash log must never itself throw and mask the original crash.
            }
            previous?.uncaughtException(thread, throwable)
        }
    }

    fun write(context: Context, throwable: Throwable, threadName: String = Thread.currentThread().name) {
        val sw = StringWriter()
        throwable.printStackTrace(PrintWriter(sw))
        val text = "Thread: $threadName\nTime: ${System.currentTimeMillis()}\n\n$sw"
        File(context.filesDir, FILE_NAME).writeText(text)
    }

    /** Returns the saved crash text and deletes it, so it is shown only once. */
    fun readAndClear(context: Context): String? {
        val file = File(context.filesDir, FILE_NAME)
        if (!file.exists()) return null
        return try {
            val text = file.readText()
            file.delete()
            text
        } catch (_: Exception) {
            null
        }
    }
}
