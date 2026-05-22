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
import com.badruddin.fypcybershield.domain.model.WhitelistType
import com.badruddin.fypcybershield.data.local.entity.UserWhitelistEntity
import com.badruddin.fypcybershield.utils.UrlAnalysisUtils
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import javax.inject.Inject

// ── UI models ─────────────────────────────────────────────────────────────────

sealed class UrlScanState {
    object Idle     : UrlScanState()
    object Scanning : UrlScanState()
    data class Success(val result: UrlScanResult) : UrlScanState()
    data class Error(val message: String)         : UrlScanState()
}

/**
 * Combined analysis result from both the ML backend and the local heuristic engine.
 *
 * @param url               The original URL entered by the user.
 * @param normalizedUrl     The URL after scheme normalisation (https:// prepended if missing).
 * @param host              Parsed hostname, or null if the URL is malformed.
 * @param mlPrediction      Backend ML verdict: "PHISHING" | "SAFE" — null if offline.
 * @param mlConfidence      Backend confidence score 0.0–1.0 — null if offline.
 * @param mlFeatures        Feature vector returned by the backend — null if offline.
 * @param heuristicScore    Local heuristic risk score 0–100.
 * @param heuristicFlags    Human-readable flag descriptions from the heuristic engine.
 * @param finalVerdict      Combined verdict: "PHISHING" | "SUSPICIOUS" | "SAFE".
 * @param finalConfidence   Confidence for the final verdict (0.0–1.0).
 * @param isBackendAvailable Whether the ML backend responded successfully.
 * @param isWhitelisted     Whether this URL was already in the user's whitelist.
 * @param savedToHistory    Whether the result was persisted to the scan_log table.
 */
data class UrlScanResult(
    val url: String,
    val normalizedUrl: String,
    val host: String?,
    // ML backend (may be null when server is offline)
    val mlPrediction: String?,
    val mlConfidence: Double?,
    val mlFeatures: Map<String, Int>?,
    // Local heuristic (always available)
    val heuristicScore: Int,
    val heuristicFlags: List<String>,
    // Combined final verdict
    val finalVerdict: String,
    val finalConfidence: Double,
    // Metadata
    val isBackendAvailable: Boolean,
    val isWhitelisted: Boolean,
    val savedToHistory: Boolean
)

// ── ViewModel ─────────────────────────────────────────────────────────────────

@HiltViewModel
class UrlScannerViewModel @Inject constructor(
    private val apiService: CyberShieldApiService,
    private val scanLogDao: ScanLogDao,
    private val userWhitelistDao: UserWhitelistDao
) : ViewModel() {

    private val _uiState = MutableStateFlow<UrlScanState>(UrlScanState.Idle)
    val uiState = _uiState.asStateFlow()

    // ── Actions ───────────────────────────────────────────────────────────────

    /**
     * Run a full URL analysis:
     *  1. Validate the input.
     *  2. Check the user's whitelist.
     *  3. Run the local heuristic engine (always available, no network required).
     *  4. Call the backend ML classifier (may fail if server is offline).
     *  5. Combine both results into a final verdict.
     *  6. Persist the outcome to the scan_log Room table.
     */
    fun scanUrl(rawInput: String) {
        val trimmed = rawInput.trim()
        if (trimmed.isBlank()) {
            _uiState.value = UrlScanState.Error("Please enter a URL to analyse")
            return
        }

        viewModelScope.launch {
            _uiState.value = UrlScanState.Scanning

            // ── Step 1: Whitelist check ───────────────────────────────────
            val isWhitelisted = userWhitelistDao.isWhitelisted(trimmed)

            // ── Step 2: Local heuristic (synchronous) ─────────────────────
            val heuristic = UrlAnalysisUtils.analyzeUrlRisk(trimmed)

            // ── Step 3: Backend ML call (may fail if offline) ─────────────
            var mlResponse: UrlScanResponse? = null
            var backendAvailable = false

            try {
                mlResponse       = apiService.scanUrl(UrlScanRequest(trimmed))
                backendAvailable = true
            } catch (_: Exception) {
                // Server offline or unreachable — fall back to heuristic only
            }

            // ── Step 4: Combine verdicts ──────────────────────────────────
            val (finalVerdict, finalConfidence) = combineVerdicts(
                mlPrediction   = mlResponse?.mlPrediction,
                mlConfidence   = mlResponse?.confidenceScore,
                heuristicScore = heuristic.riskScore
            )

            // ── Step 5: Save to scan_log ──────────────────────────────────
            val threatResult = when (finalVerdict) {
                "PHISHING"   -> ScanResult.MALICIOUS.name
                "SUSPICIOUS" -> ScanResult.SUSPICIOUS.name
                else         -> ScanResult.CLEAN.name
            }
            val savedOk = try {
                scanLogDao.insertScanLog(
                    ScanLogEntity(
                        timestamp    = System.currentTimeMillis(),
                        packageName  = heuristic.normalizedUrl ?: trimmed,
                        threatResult = threatResult
                    )
                )
                true
            } catch (_: Exception) {
                false
            }

            // ── Step 6: Emit result ───────────────────────────────────────
            _uiState.value = UrlScanState.Success(
                UrlScanResult(
                    url                  = trimmed,
                    normalizedUrl        = heuristic.normalizedUrl ?: trimmed,
                    host                 = heuristic.host,
                    mlPrediction         = mlResponse?.mlPrediction,
                    mlConfidence         = mlResponse?.confidenceScore,
                    mlFeatures           = mlResponse?.featuresExtracted,
                    heuristicScore       = heuristic.riskScore,
                    heuristicFlags       = heuristic.redFlags,
                    finalVerdict         = finalVerdict,
                    finalConfidence      = finalConfidence,
                    isBackendAvailable   = backendAvailable,
                    isWhitelisted        = isWhitelisted,
                    savedToHistory       = savedOk
                )
            )
        }
    }

    /**
     * Add the most recently scanned URL to the user's whitelist.
     * No-op if no scan has been completed yet.
     */
    fun whitelistCurrentUrl() {
        val state = _uiState.value
        if (state !is UrlScanState.Success) return
        val url = state.result.normalizedUrl

        viewModelScope.launch {
            userWhitelistDao.addToWhitelist(
                UserWhitelistEntity(
                    identifierString = url,
                    type             = WhitelistType.URL.name
                )
            )
        }
    }

    /** Reset the screen back to the idle / input state. */
    fun reset() {
        _uiState.value = UrlScanState.Idle
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    /**
     * Merge the ML backend result with the local heuristic score into a single
     * verdict + confidence pair.
     *
     * Priority rules:
     *  - Backend PHISHING with any heuristic score  → PHISHING
     *  - Backend SAFE but heuristic ≥ 50            → SUSPICIOUS (override)
     *  - Backend SAFE and heuristic < 50             → SAFE
     *  - Backend offline and heuristic ≥ 60          → PHISHING (heuristic only)
     *  - Backend offline and heuristic 30–59         → SUSPICIOUS
     *  - Backend offline and heuristic < 30           → SAFE
     */
    private fun combineVerdicts(
        mlPrediction: String?,
        mlConfidence: Double?,
        heuristicScore: Int
    ): Pair<String, Double> {
        return when {
            mlPrediction == "PHISHING"                  ->
                "PHISHING"   to (mlConfidence ?: 0.90)

            mlPrediction == "SAFE" && heuristicScore >= 50 ->
                "SUSPICIOUS" to 0.65

            mlPrediction == "SAFE"                      ->
                "SAFE"       to (mlConfidence ?: 0.80)

            // Backend offline — heuristic-only mode
            mlPrediction == null && heuristicScore >= 60 ->
                "PHISHING"   to (heuristicScore / 100.0)

            mlPrediction == null && heuristicScore >= 30 ->
                "SUSPICIOUS" to (heuristicScore / 100.0)

            else                                        ->
                "SAFE"       to ((100 - heuristicScore) / 100.0)
        }
    }
}
