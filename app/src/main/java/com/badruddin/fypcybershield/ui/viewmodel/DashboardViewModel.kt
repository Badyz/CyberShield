package com.badruddin.fypcybershield.ui.viewmodel

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.badruddin.fypcybershield.data.local.dao.ScanLogDao
import com.badruddin.fypcybershield.data.local.dao.UserWhitelistDao
import com.badruddin.fypcybershield.data.local.entity.ScanLogEntity
import com.badruddin.fypcybershield.data.remote.api.CyberShieldApiService
import com.badruddin.fypcybershield.data.remote.dto.HashScanRequest
import com.badruddin.fypcybershield.domain.model.ScanResult
import com.badruddin.fypcybershield.domain.model.ThreatSeverity
import com.badruddin.fypcybershield.utils.ApkScannerUtils
import com.badruddin.fypcybershield.utils.SecurityConstants
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.util.concurrent.TimeUnit
import javax.inject.Inject

// ── UI-layer models ───────────────────────────────────────────────────────────

/** Represents the current state of the security scan. */
enum class ScanState {
    IDLE,           // App just launched, no scan run yet
    SCANNING,       // Scan in progress
    SECURE,         // Scan completed — no threats
    THREATS_FOUND   // Scan completed — one or more threats detected
}

/** Per-app progress reported while the scan is running. */
data class ScanProgress(
    val current: Int,
    val total: Int,
    val currentPackage: String
)

/** A single row in the Recent Activity list. */
data class ActivityItem(
    val id: Long,
    val title: String,
    val subtitle: String,
    val severity: ThreatSeverity,
    val timeAgo: String
)

// ── ViewModel ─────────────────────────────────────────────────────────────────

@HiltViewModel
class DashboardViewModel @Inject constructor(
    private val apiService: CyberShieldApiService,
    @ApplicationContext private val context: Context,
    private val scanLogDao: ScanLogDao,
    private val userWhitelistDao: UserWhitelistDao
) : ViewModel() {

    // ── Mutable state ──────────────────────────────────────────────────────────

    private val _scanState    = MutableStateFlow(ScanState.IDLE)
    private val _scanProgress = MutableStateFlow<ScanProgress?>(null)
    private val _errorMessage = MutableStateFlow<String?>(null)

    val scanState:    StateFlow<ScanState>     = _scanState.asStateFlow()
    val scanProgress: StateFlow<ScanProgress?> = _scanProgress.asStateFlow()
    val errorMessage: StateFlow<String?>       = _errorMessage.asStateFlow()

    private var scanJob: Job? = null

    // ── Derived state from Room ────────────────────────────────────────────────

    /** All scan logs, newest first — backs the activity list. */
    private val recentLogs = scanLogDao.getAllScanLogs()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    /** Total number of scan records in the database. */
    val scanCount: StateFlow<Int> = scanLogDao.getScanCount()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    /** Count of MALICIOUS or SUSPICIOUS entries — drives the dashboard badge. */
    val threatCount: StateFlow<Int> = recentLogs
        .map { logs ->
            logs.count {
                it.threatResult == ScanResult.MALICIOUS.name ||
                it.threatResult == ScanResult.SUSPICIOUS.name
            }
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    /**
     * Human-readable "time since last scan" string derived from the newest log row.
     * Falls back to "Never" when the history is empty.
     */
    val lastScanTimeAgo: StateFlow<String> = recentLogs
        .map { logs -> logs.firstOrNull()?.let { formatTimeAgo(it.timestamp) } ?: "Never" }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), "Never")

    /**
     * Recent activity list for the dashboard.
     * Maps real scan logs when available; shows placeholder data during development.
     */
    val activityItems: StateFlow<List<ActivityItem>> = recentLogs
        .map { logs ->
            if (logs.isNotEmpty()) logs.take(20).map { it.toActivityItem() }
            else sampleActivities
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), sampleActivities)

    // ── Actions ───────────────────────────────────────────────────────────────

    /**
     * Start (or cancel) the device-wide scan.
     *
     * Flow:
     *   1. Collect all user-installed apps via [ApkScannerUtils].
     *   2. Skip whitelisted packages via [UserWhitelistDao].
     *   3. Per app: compute SHA-256 → call `/scan/hash` → persist to [ScanLogDao].
     *   4. Set final [ScanState] based on any MALICIOUS / SUSPICIOUS findings.
     *
     * If called while [ScanState.SCANNING], cancels the in-progress scan instead.
     */
    fun startQuickScan() {
        if (_scanState.value == ScanState.SCANNING) {
            scanJob?.cancel()
            _scanState.value   = ScanState.IDLE
            _scanProgress.value = null
            return
        }

        scanJob = viewModelScope.launch {
            _scanState.value   = ScanState.SCANNING
            _errorMessage.value = null

            try {
                // 1. Get user-installed apps, excluding whitelisted identifiers
                val apps = ApkScannerUtils.getUserInstalledApps(context)
                    .filter { !userWhitelistDao.isWhitelisted(it.packageName) }

                val total = apps.size
                var foundThreats = false

                // 2. Scan each app
                for ((index, appInfo) in apps.withIndex()) {
                    _scanProgress.value = ScanProgress(
                        current        = index + 1,
                        total          = total,
                        currentPackage = appInfo.packageName
                    )
                    // Check for dangerous permissions — used to upgrade scan verdict to SUSPICIOUS
                    val permissions = ApkScannerUtils.getApkPermissions(context, appInfo.sourceDir)
                    val hasHighRiskPermissions = permissions.any {
                        SecurityConstants.DANGEROUS_PERMISSIONS.contains(it)
                    }

                    try {
                        // a. Compute SHA-256 (IO-bound, 8 KB chunked)
                        val sha256 = ApkScannerUtils.calculateSha256(appInfo.sourceDir)
                            ?: continue   // skip if file is unreadable

                        // b. Send to backend VirusTotal proxy
                        val response = apiService.scanHash(
                            HashScanRequest(
                                sha256Hash  = sha256,
                                packageName = appInfo.packageName
                            )
                        )

                        // c. Determine verdict — upgrade CLEAN → SUSPICIOUS when
                        //    dangerous permissions are present (defence-in-depth)
                        val verdict = when (response.verdict.uppercase()) {
                            "MALICIOUS"  -> ScanResult.MALICIOUS.name
                            "SUSPICIOUS" -> ScanResult.SUSPICIOUS.name
                            "CLEAN"      -> if (hasHighRiskPermissions)
                                                ScanResult.SUSPICIOUS.name
                                            else
                                                ScanResult.CLEAN.name
                            else         -> ScanResult.ERROR.name
                        }
                        scanLogDao.insertScanLog(
                            ScanLogEntity(
                                timestamp    = System.currentTimeMillis(),
                                packageName  = appInfo.packageName,
                                threatResult = verdict
                            )
                        )

                        if (verdict == ScanResult.MALICIOUS.name ||
                            verdict == ScanResult.SUSPICIOUS.name) {
                            foundThreats = true
                        }

                    } catch (e: CancellationException) {
                        throw e   // propagate so the outer try-catch resets state
                    } catch (_: Exception) {
                        // Individual app scan failed — log it and continue
                        scanLogDao.insertScanLog(
                            ScanLogEntity(
                                timestamp    = System.currentTimeMillis(),
                                packageName  = appInfo.packageName,
                                threatResult = ScanResult.ERROR.name
                            )
                        )
                    }
                }

                _scanState.value = if (foundThreats) ScanState.THREATS_FOUND else ScanState.SECURE

            } catch (e: CancellationException) {
                // User pressed STOP or ViewModel cleared — caller already reset state
                throw e
            } catch (e: Exception) {
                _errorMessage.value = "Scan failed: ${e.localizedMessage ?: "Unknown error"}"
                _scanState.value    = ScanState.IDLE
            } finally {
                _scanProgress.value = null
            }
        }
    }

    /** Dismiss the current error banner. */
    fun clearError() {
        _errorMessage.value = null
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private fun ScanLogEntity.toActivityItem(): ActivityItem {
        val severity = when (threatResult) {
            ScanResult.MALICIOUS.name  -> ThreatSeverity.CRITICAL
            ScanResult.SUSPICIOUS.name -> ThreatSeverity.HIGH
            ScanResult.ERROR.name      -> ThreatSeverity.MEDIUM
            else                       -> ThreatSeverity.LOW
        }
        val title = when (threatResult) {
            ScanResult.MALICIOUS.name  -> "Malicious App Detected"
            ScanResult.SUSPICIOUS.name -> "Suspicious App Flagged"
            ScanResult.ERROR.name      -> "Scan Error"
            else                       -> "App Scan Completed"
        }
        return ActivityItem(
            id       = id,
            title    = title,
            subtitle = packageName,
            severity = severity,
            timeAgo  = formatTimeAgo(timestamp)
        )
    }

    private fun formatTimeAgo(timestamp: Long): String {
        val diff = System.currentTimeMillis() - timestamp
        return when {
            diff < TimeUnit.MINUTES.toMillis(1) -> "Just now"
            diff < TimeUnit.HOURS.toMillis(1)   -> "${TimeUnit.MILLISECONDS.toMinutes(diff)}m ago"
            diff < TimeUnit.DAYS.toMillis(1)    -> "${TimeUnit.MILLISECONDS.toHours(diff)}h ago"
            else                                -> "${TimeUnit.MILLISECONDS.toDays(diff)}d ago"
        }
    }

    // ── Sample / placeholder data ─────────────────────────────────────────────

    companion object {
        val sampleActivities = listOf(
            ActivityItem(1, "Phishing URL Blocked",      "Malicious link intercepted",             ThreatSeverity.CRITICAL, "2 mins ago"),
            ActivityItem(2, "Suspicious App Detected",   "com.unknown.apk requested root access",  ThreatSeverity.HIGH,     "18 mins ago"),
            ActivityItem(3, "Network Anomaly",           "Unexpected outbound traffic on port 443", ThreatSeverity.MEDIUM,  "1 hour ago"),
            ActivityItem(4, "Permission Audit Complete", "3 apps flagged for review",               ThreatSeverity.MEDIUM,  "2 hours ago"),
            ActivityItem(5, "System Scan Complete",      "No new threats found",                    ThreatSeverity.LOW,     "3 hours ago"),
        )
    }
}
