package com.badruddin.fypcybershield.data.repository

import com.badruddin.fypcybershield.data.local.dao.ThreatDao
import com.badruddin.fypcybershield.data.local.entity.toDomain
import com.badruddin.fypcybershield.data.local.entity.toEntity
import com.badruddin.fypcybershield.data.remote.api.CyberShieldApiService
import com.badruddin.fypcybershield.data.remote.dto.AnalyseRequestDto
import com.badruddin.fypcybershield.data.remote.dto.toDomain
import com.badruddin.fypcybershield.domain.model.Threat
import com.badruddin.fypcybershield.domain.repository.ThreatRepository
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import javax.inject.Inject

/**
 * Concrete repository that wires together the Room DAO (local cache)
 * and the Retrofit API service (remote source).
 *
 * Injected automatically by Hilt via RepositoryModule.
 */
class ThreatRepositoryImpl @Inject constructor(
    private val dao: ThreatDao,
    private val api: CyberShieldApiService
) : ThreatRepository {

    /**
     * Return a live stream of locally cached threats.
     * The UI collects this Flow and re-renders whenever Room changes.
     */
    override fun getThreats(): Flow<List<Threat>> =
        dao.getAllThreats().map { entities -> entities.map { it.toDomain() } }

    /**
     * Pull the latest threat list from the Python backend and upsert into Room.
     * Call this from a ViewModel or WorkManager background task.
     */
    override suspend fun refreshThreats() {
        val remote = api.getThreats()
        dao.clearAll()
        dao.insertAll(remote.map { it.toDomain().toEntity() })
    }

    /**
     * Send an analysis request to the backend, persist the result, and return it.
     */
    override suspend fun analyseTarget(target: String): Threat {
        val result = api.analyseTarget(AnalyseRequestDto(target)).toDomain()
        dao.insert(result.toEntity())
        return result
    }
}
