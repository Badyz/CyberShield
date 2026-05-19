package com.badruddin.fypcybershield.domain.model

/**
 * Pure domain model — no Room annotations, no Retrofit annotations.
 * This is the entity your UI and use-cases work with.
 */
data class Threat(
    val id: Long = 0,
    val name: String,
    val description: String,
    val severity: ThreatSeverity,
    val timestamp: Long = System.currentTimeMillis()
)

enum class ThreatSeverity { LOW, MEDIUM, HIGH, CRITICAL }
