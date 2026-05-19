package com.badruddin.fypcybershield.domain.usecase

import com.badruddin.fypcybershield.domain.model.Threat
import com.badruddin.fypcybershield.domain.repository.ThreatRepository
import javax.inject.Inject

/**
 * Use case: send a target (APK path, URL, package name) to the Python
 * backend for analysis and return the resulting Threat report.
 */
class AnalyseTargetUseCase @Inject constructor(
    private val repository: ThreatRepository
) {
    suspend operator fun invoke(target: String): Threat =
        repository.analyseTarget(target)
}
