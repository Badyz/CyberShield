package com.badruddin.fypcybershield.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.badruddin.fypcybershield.data.local.dao.ScanLogDao
import com.badruddin.fypcybershield.data.local.dao.UserWhitelistDao
import com.badruddin.fypcybershield.data.local.entity.ScanLogEntity
import com.badruddin.fypcybershield.data.remote.api.CyberShieldApiService
import com.badruddin.fypcybershield.data.remote.dto.UrlScanRequest
import com.badruddin.fypcybershield.domain.model.ScanResult
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import javax.inject.Inject

// ── UI state ─────────────────────────────────────────────────────────────────

sealed class UrlScanUiState {
    data object Idle    : UrlScanUiState()
    data object Scanning: UrlScanUiState()
    data class  Result(
        val url           : String,
        val verdict       : String,     // "PHISHING" | "SUSPICIOUS" | "SAFE"
        val confidence    : Float,      // 0.0 – 1.0
        val modelUsed     : String,     // e.g. "VirusTotal", "ML:RandomForest"
        val features      : Map<String, Int>,
        val savedToHistory: Boolean = false,
        val isWhitelisted : Boolean = false,

        // ── VirusTotal engine breakdown (null when VT was not used) ──────────
        val vtMalicious  : Int?    = null,
        val vtSuspicious : Int?    = null,
        val vtHarmless   : Int?    = null,
        val vtUndetected : Int?    = null,
        val vtTotal      : Int?    = null,
        val vtThreatScore: Float?  = null,
        val vtPermalink  : String? = null,
        val vtNote       : String? = null,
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
     *  1. Check user whitelist → mark safe immediately if whitelisted.
     *  2. POST to backend /api/v1/scan/url.
     *     - Backend tries VirusTotal first (real engine counts).
     *     - Falls back to ML model if VT is unavailable or rate-limited.
     *  3. Persist verdict to scan_log.
     */
    fun scanUrl(rawUrl: String) {
        val url = rawUrl.trim()
        if (url.isBlank()) return

        viewModelScope.launch {
            _uiState.value = UrlScanUiState.Scanning

            try {
                // 1. Whitelist check
                val whitelisted = userWhitelistDao.isWhitelisted(url) ||
                    runCatching {
                        userWhitelistDao.isWhitelisted(extractHost(url))
                    }.getOrDefault(false)

                if (whitelisted) {
                    _uiState.value = UrlScanUiState.Result(
                        url           = url,
                        verdict       = "SAFE",
                        confidence    = 1.0f,
                        modelUsed     = "Whitelist",
                        features      = emptyMap(),
                        isWhitelisted = true,
                        savedToHistory = false
                    )
                    return@launch
                }

                // 2. Backend scan (VT primary → ML fallback)
                val resp = apiService.scanUrl(UrlScanRequest(url))

                val verdict   = resp.prediction.uppercase()
                val scanResult = when (verdict) {
                    "PHISHING"   -> ScanResult.MALICIOUS.name
                    "SUSPICIOUS" -> ScanResult.SUSPICIOUS.name
                    else         -> ScanResult.CLEAN.name
                }

                // 3. Persist to scan_log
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
                    confidence     = resp.confidence,
                    modelUsed      = resp.modelUsed,
                    features       = resp.features,
                    savedToHistory = true,
                    vtMalicious    = resp.vtMalicious,
                    vtSuspicious   = resp.vtSuspicious,
                    vtHarmless     = resp.vtHarmless,
                    vtUndetected   = resp.vtUndetected,
                    vtTotal        = resp.vtTotal,
                    vtThreatScore  = resp.vtThreatScore,
                    vtPermalink    = resp.vtPermalink,
                    vtNote         = resp.vtNote,
                )

            } catch (e: Exception) {
                val message = when {
                    e.message?.contains("Unable to resolve host") == true ||
                    e.message?.contains("Connection refused") == true ->
                        "Cannot reach backend server. Make sure the Python server is running."
                    e.message?.contains("timeout") == true ->
                        "Connection timed out. Check your network connection."
                    else -> e.localizedMessage ?: "Scan failed. Please try again."
                }
                _uiState.value = UrlScanUiState.Error(message)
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
