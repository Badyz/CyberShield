package com.badruddin.fypcybershield.data.local.entity

import androidx.room.Entity
import androidx.room.PrimaryKey
import com.badruddin.fypcybershield.domain.model.Threat
import com.badruddin.fypcybershield.domain.model.ThreatSeverity

/**
 * Room database entity — maps to the "threats" table.
 * Keep Android/Room annotations out of the domain layer.
 */
@Entity(tableName = "threats")
data class ThreatEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0,
    val name: String,
    val description: String,
    val severity: String,          // stored as string; cast on read
    val timestamp: Long
)

// ── Mappers ──────────────────────────────────────────────────────────────────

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
