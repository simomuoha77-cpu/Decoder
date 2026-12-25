package com.juan.apkdecode

import android.database.sqlite.SQLiteDatabase
import org.json.JSONObject
import java.io.File

/**
 * Engine F: inspects SQLite database files embedded in the APK (assets, res/raw, or any entry
 * whose header matches "SQLite format 3"). Opened read-only from a private cache copy; the
 * original APK bytes are never modified. Only tables/columns whose names suggest VPN server
 * configuration are surfaced as candidate records; everything else is left alone.
 */
object DbEngine {

    private val SQLITE_MAGIC = "SQLite format 3\u0000".toByteArray(Charsets.US_ASCII)

    fun looksLikeSqlite(bytes: ByteArray): Boolean {
        if (bytes.size < SQLITE_MAGIC.size) return false
        for (i in SQLITE_MAGIC.indices) if (bytes[i] != SQLITE_MAGIC[i]) return false
        return true
    }

    /**
     * Opens [bytes] as a SQLite database and returns every row of every table whose name or
     * columns reference configuration-like fields, as JSON objects (column name -> value),
     * plus a summary of what was inspected. Returns null if the file cannot be opened as a
     * database (e.g. corrupted, encrypted with SQLCipher, or using an unsupported page format).
     */
    fun inspect(bytes: ByteArray, cacheDir: File, entryName: String): DbInspectionResult? {
        val temp = File(cacheDir, "db-scan-${System.nanoTime()}.sqlite")
        return try {
            temp.writeBytes(bytes)
            val db = SQLiteDatabase.openDatabase(
                temp.absolutePath, null,
                SQLiteDatabase.OPEN_READONLY or SQLiteDatabase.NO_LOCALIZED_COLLATORS
            )
            val rowObjects = mutableListOf<JSONObject>()
            val findings = mutableListOf<DbFinding>()
            val failures = mutableListOf<String>()
            db.use { conn ->
                val tableCursor = conn.rawQuery(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT 200", null
                )
                val tableNames = mutableListOf<String>()
                tableCursor.use { c -> while (c.moveToNext()) tableNames.add(c.getString(0)) }

                for (table in tableNames) {
                    try {
                        val cursor = conn.rawQuery("SELECT * FROM \"$table\" LIMIT 500", null)
                        cursor.use { c ->
                            val columns = c.columnNames.toList()
                            val matchedCols = columns.filter { col ->
                                col.lowercase() in ProfileSchema.SERVER_FIELDS_LOWER ||
                                    ProfileSchema.STRONG_HOST_FIELDS_LOWER.any { col.lowercase().contains(it) }
                            }
                            var rows = 0
                            if (matchedCols.size >= 2) {
                                while (c.moveToNext()) {
                                    rows++
                                    val obj = JSONObject()
                                    for ((idx, col) in columns.withIndex()) {
                                        if (idx >= 60) break
                                        obj.put(col, cellToString(c, idx))
                                    }
                                    rowObjects.add(obj)
                                }
                                findings.add(DbFinding(table, rows, matchedCols))
                            }
                        }
                    } catch (e: Exception) {
                        failures.add("$table: ${e.javaClass.simpleName}")
                    }
                }
            }
            DbInspectionResult(entryName, findings, rowObjects, failures, null)
        } catch (e: Exception) {
            DbInspectionResult(entryName, emptyList(), emptyList(), emptyList(), e.javaClass.simpleName + ": " + (e.message ?: ""))
        } finally {
            temp.delete()
        }
    }

    private fun cellToString(c: android.database.Cursor, idx: Int): Any {
        return when (c.getType(idx)) {
            android.database.Cursor.FIELD_TYPE_INTEGER -> c.getLong(idx)
            android.database.Cursor.FIELD_TYPE_FLOAT -> c.getDouble(idx)
            android.database.Cursor.FIELD_TYPE_NULL -> ""
            android.database.Cursor.FIELD_TYPE_BLOB -> "[BLOB ${c.getBlob(idx)?.size ?: 0} bytes]"
            else -> c.getString(idx) ?: ""
        }
    }
}

data class DbInspectionResult(
    val entryName: String,
    val findings: List<DbFinding>,
    val rows: List<JSONObject>,
    val tableFailures: List<String>,
    val openError: String?
)
