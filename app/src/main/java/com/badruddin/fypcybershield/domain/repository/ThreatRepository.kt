package com.badruddin.fypcybershield.domain.repository

import com.badruddin.fypcybershield.domain.model.Threat
import kotlinx.coroutines.flow.Flow

/**
 * Contract defined in the domain layer.
 * The data layer provides the concrete implementation.
 * This keeps the domain layer framework-independent.
 */
interface ThreatRepository {
    /** Stream of locally cached threats (Room). */
    fun getThreats(): Flow<List<Threat>>

    /** Fetch latest threats from the Python backend and refresh local cache. */
    suspend fun refreshThreats()

    /** Analyse a single APK / URL / file path against the backend. */
    suspend fun analyseTarget(target: String): Threat
}
