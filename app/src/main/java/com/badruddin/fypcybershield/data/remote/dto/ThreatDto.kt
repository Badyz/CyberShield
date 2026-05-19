package com.badruddin.fypcybershield.data.remote.dto

import com.badruddin.fypcybershield.domain.model.Threat
import com.badruddin.fypcybershield.domain.model.ThreatSeverity
import com.google.gson.annotations.SerializedName

/**
 * Data Transfer Object for the /threats endpoint.
 * Field names match the JSON keys returned by the Python backend.
 */
data class ThreatDto(
    @SerializedName("id")          val id: Long,
    @SerializedName("name")        val name: String,
    @SerializedName("description") val description: String,
    @SerializedName("severity")    val severity: String,   // "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    @SerializedName("timestamp")   val timestamp: Long
)

/** Maps a network DTO → domain model. */
fun ThreatDto.toDomain(): Threat = Threat(
    id          = id,
    name        = name,
    description = description,
    severity    = runCatching { ThreatSeverity.valueOf(severity.uppercase()) }
                      .getOrDefault(ThreatSeverity.LOW),
    timestamp   = timestamp
)

/**
 * Request body sent to POST /analyse.
 */
data class AnalyseRequestDto(
    @SerializedName("target") val target: String
)
