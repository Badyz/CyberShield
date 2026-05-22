package com.badruddin.fypcybershield.data.local.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.PrimaryKey
import com.badruddin.fypcybershield.domain.model.Threat
import com.badruddin.fypcybershield.domain.model.ThreatSeverity

/**
 * Room database entity — maps to the "threats" table.
 *
 * NOTE: Keep this in sync with the legacy ThreatDto from the backend.
 * APK scan results go to [ScanLogEntity], not here.
 * This table is reserved for threats fetched from GET /threats.
 */
@Entity(tableName = "threats")
data class ThreatEntity(
    @PrimaryKey(autoGenerate = true)
    @ColumnInfo(name = "id")
    val id: Long = 0L,

    @ColumnInfo(name = "name")
    val name: String,

    @ColumnInfo(name = "description")
    val description: String,

    @ColumnInfo(name = "severity")
    val severity: String,   // Stored as name string (LOW / MEDIUM / HIGH / CRITICAL)

    @ColumnInfo(name = "timestamp")
    val timestamp: Long = System.currentTimeMillis()
)

// ── Mappers ───────────────────────────────────────────────────────────────────

fun ThreatEntity.toDomain(): Threat = Threat(
    id          = id,
    name        = name,
    description = description,
    severity    = runCatching { ThreatSeverity.valueOf(severity) }
                      .getOrDefault(ThreatSeverity.LOW),
    timestamp   = timestamp
)

fun Threat.toEntity(): ThreatEntity = ThreatEntity(
    id          = id,
    name        = name,
    description = description,
    severity    = severity.name,
    timestamp   = timestamp
)
