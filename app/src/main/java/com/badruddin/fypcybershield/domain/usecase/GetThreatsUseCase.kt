package com.badruddin.fypcybershield.domain.usecase

import com.badruddin.fypcybershield.domain.model.Threat
import com.badruddin.fypcybershield.domain.repository.ThreatRepository
import kotlinx.coroutines.flow.Flow
import javax.inject.Inject

/**
 * Single-responsibility use case: provide a stream of all known threats.
 * Injected by Hilt; wraps the repository to isolate business logic.
 */
class GetThreatsUseCase @Inject constructor(
    private val repository: ThreatRepository
) {
    operator fun invoke(): Flow<List<Threat>> = repository.getThreats()
}
