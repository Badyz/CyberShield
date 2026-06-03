package com.badruddin.fypcybershield.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.badruddin.fypcybershield.data.local.dao.ScanLogDao
import com.badruddin.fypcybershield.data.local.dao.UserWhitelistDao
import com.badruddin.fypcybershield.data.local.entity.ScanLogEntity
import com.badruddin.fypcybershield.data.remote.api.CyberShieldApiService
import com.badruddin.fypcybershield.data.remote.dto.UrlScanRequest
import com.badruddin.fypcybershield.data.remote.dto.UrlScanResponse
import com.badruddin.fypcybershield.domain.model.ScanResult
import com.badruddin.fypcybershield.utils.UrlAnalysisUtils
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import javax.inject.Inject

// ── UI state sealed class ─────────────────────────────────────────────────────

sealed class UrlScanUiState {
    data object Idle    : UrlScanUiState()
    data object Scanning: UrlScanUiState()
    data class  Result(
        val url             : String,
        val verdict         : String,          // "PHISHING", "SUSPICIOUS", "SAFE"
        val confidence      : Float,           // 0.0 – 1.0
        val modelUsed       : String,
        val features        : Map<String, Int>,
        val heuristicScore  : Int,
        val redFlags        : List<String>,
        val savedToHistory  : Boolean = false,
        val isWhitelisted   : Boolean = false,
        val mlAvailable     : Boolean = true
    ) : UrlScanUiState()
    data class  Error(val message: String) : UrlScanUiState()
}

// ── ViewModel ─────────────────────────────────────────────────────────────────

@HiltViewModel
class UrlScannerViewModel @Inject constructor(
    private val apiService      : CyberShieldApiService,
    private val scanLogDao      : ScanLogDao,
    private val userWhitelistDao: UserWhitelistDao
) : ViewModel() {

    private val _uiState = MutableStateFlow<UrlScanUiState>(UrlScanUiState.Idle)
    val uiState: StateFlow<UrlScanUiState> = _uiState.asStateFlow()

    // ── Actions ───────────────────────────────────────────────────────────────

    /**
     * Scan the supplied URL.
     *
     * Pipeline:
     *  1. Check whitelist → skip ML, mark as safe if whitelisted.
     *  2. Run local heuristic (offline, instant).
     *  3. Try backend ML model — gracefully degrade to heuristic-only if server unreachable.
     *  4. Persist verdict to scan_log.
     */
    fun scanUrl(rawUrl: String) {
        val url = rawUrl.trim()
        if (url.isBlank()) return

        viewModelScope.launch {
            _uiState.value = UrlScanUiState.Scanning

            try {
                // 1. Whitelist check
                val whitelisted = userWhitelistDao.isWhitelisted(url) ||
                    runCatching { userWhitelistDao.isWhitelisted(extractHost(url)) }.getOrDefault(false)

                if (whitelisted) {
                    _uiState.value = UrlScanUiState.Result(
                        url           = url,
                        verdict       = "SAFE",
                        confidence    = 1.0f,
                        modelUsed     = "Whitelist",
                        features      = emptyMap(),
                        heuristicScore = 0,
                        redFlags      = listOf("URL is in your whitelist"),
                        isWhitelisted = true
                    )
                    return@launch
                }

                // 2. Local heuristic (always runs, provides baseline)
                val heuristic = UrlAnalysisUtils.analyzeUrlRisk(url)

                // 3. Try backend ML
                var mlResponse: UrlScanResponse? = null
                var mlAvailable = true
                try {
                    mlResponse = apiService.scanUrl(UrlScanRequest(url))
                } catch (_: Exception) {
                    mlAvailable = false
                }

                // 4. Derive combined verdict
                val verdict: String
                val confidence: Float
                val modelUsed: String

                if (mlResponse != null) {
                    // Backend ML takes precedence; heuristic can upgrade to SUSPICIOUS
                    val mlVerdict = mlResponse.prediction.uppercase()
                    verdict = when {
                        mlVerdict == "PHISHING"             -> "PHISHING"
                        heuristic.riskScore >= 60           -> "PHISHING"
                        heuristic.riskScore >= 25           -> "SUSPICIOUS"
                        else                                -> mlVerdict
                    }
                    confidence = mlResponse.confidence
                    modelUsed  = mlResponse.modelUsed
                } else {
                    // Heuristic-only fallback
                    verdict = when {
                        heuristic.riskScore >= 60 -> "PHISHING"
                        heuristic.riskScore >= 25 -> "SUSPICIOUS"
                        else                      -> "SAFE"
                    }
                    confidence = heuristic.riskScore / 100f
                    modelUsed  = "Local Heuristic"
                }

                // 5. Persist to scan_log
                val scanResult = when (verdict) {
                    "PHISHING"   -> ScanResult.MALICIOUS.name
                    "SUSPICIOUS" -> ScanResult.SUSPICIOUS.name
                    else         -> ScanResult.CLEAN.name
                }
                scanLogDao.insertScanLog(
                    ScanLogEntity(
                        timestamp    = System.currentTimeMillis(),
                        packageName  = url,
                        threatResult = scanResult
                    )
                )

                _uiState.value = UrlScanUiState.Result(
                    url            = url,
                    verdict        = verdict,
                    confidence     = confidence,
                    modelUsed      = modelUsed,
                    features       = mlResponse?.features ?: emptyMap(),
                    heuristicScore = heuristic.riskScore,
                    redFlags       = heuristic.redFlags,
                    savedToHistory = true,
                    mlAvailable    = mlAvailable
                )

            } catch (e: Exception) {
                _uiState.value = UrlScanUiState.Error(
                    e.localizedMessage ?: "Unknown error occurred"
                )
            }
        }
    }

    /** Add the current URL to the user whitelist so future scans skip it. */
    fun whitelistCurrentUrl() {
        val state = _uiState.value as? UrlScanUiState.Result ?: return
        viewModelScope.launch {
            userWhitelistDao.addToWhitelist(
                com.badruddin.fypcybershield.data.local.entity.UserWhitelistEntity(
                    identifierString = state.url,
                    type             = com.badruddin.fypcybershield.domain.model.WhitelistType.URL.name
                )
            )
            _uiState.value = state.copy(isWhitelisted = true)
        }
    }

    /** Reset back to idle so the user can scan a new URL. */
    fun reset() {
        _uiState.value = UrlScanUiState.Idle
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private fun extractHost(url: String): String =
        runCatching {
            java.net.URI(if (url.startsWith("http")) url else "https://$url").host ?: url
        }.getOrDefault(url)
}
