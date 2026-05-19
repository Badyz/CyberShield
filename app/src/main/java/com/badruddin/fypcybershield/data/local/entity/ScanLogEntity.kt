package com.badruddin.fypcybershield.data.local.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.badruddin.fypcybershield.domain.model.ScanLog
import com.badruddin.fypcybershield.domain.model.ScanResult

/**
 * Room entity — maps to the [scan_log] table.
 *
 * Schema
 * ──────────────────────────────────────────────────────────────────────────
 * | Column        | SQLite type | Description                              |
 * |---------------|-------------|------------------------------------------|
 * | id            | INTEGER PK  | Auto-incremented row identifier           |
 * | timestamp     | INTEGER     | Unix epoch milliseconds of the scan       |
 * | package_name  | TEXT        | App package name or URL that was scanned  |
 * | threat_result | TEXT        | ScanResult enum name (CLEAN / SUSPICIOUS  |
 * |               |             |   / MALICIOUS / ERROR)                    |
 * ──────────────────────────────────────────────────────────────────────────
 *
 * Indexed on [packageName] to make per-app history lookups fast.
 */
@Entity(
    tableName = "scan_log",
    indices   = [Index(value = ["package_name"])]
)
data class ScanLogEntity(

    @PrimaryKey(autoGenerate = true)
    @ColumnInfo(name = "id")
    val id: Long = 0,

    @ColumnInfo(name = "timestamp")
    val timestamp: Long,

    @ColumnInfo(name = "package_name")
    val packageName: String,

    /** Stored as the [ScanResult] enum's [name] string for human-readable SQL. */
    @ColumnInfo(name = "threat_result")
    val threatResult: String
)

// ── Bidirectional mappers ─────────────────────────────────────────────────────

/** Converts a database row → clean domain object. */
fun ScanLogEntity.toDomain(): ScanLog = ScanLog(
    id           = id,
    timestamp    = timestamp,
    packageName  = packageName,
    threatResult = runCatching { ScanResult.valueOf(threatResult) }
                       .getOrDefault(ScanResult.ERROR)
)

/** Converts a domain object → database row ready for insertion. */
fun ScanLog.toEntity(): ScanLogEntity = ScanLogEntity(
    id           = id,
    timestamp    = timestamp,
    packageName  = packageName,
    threatResult = threatResult.name
)
