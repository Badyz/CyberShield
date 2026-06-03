package com.badruddin.fypcybershield.ui.viewmodel

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.badruddin.fypcybershield.data.local.dao.ScanLogDao
import com.badruddin.fypcybershield.data.local.dao.UserWhitelistDao
import com.badruddin.fypcybershield.data.remote.api.CyberShieldApiService
import com.badruddin.fypcybershield.data.remote.dto.MlStatusDto
import com.badruddin.fypcybershield.service.ApkDownloadObserverService
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

/** Represents the live state of the ML metrics fetch. */
sealed class MlMetricsState {
    data object Idle     : MlMetricsState()
    data object Loading  : MlMetricsState()
    data class  Loaded(val data: MlStatusDto) : MlMetricsState()
    data class  Failed(val message: String)   : MlMetricsState()
}

/** Represents the live state of the backend connectivity test. */
sealed class ConnectionStatus {
    data object Idle        : ConnectionStatus()
    data object Checking    : ConnectionStatus()
    data class  Success(val message: String) : ConnectionStatus()
    data class  Failure(val message: String) : ConnectionStatus()
}

@HiltViewModel
class SettingsViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    private val apiService: CyberShieldApiService,
    private val scanLogDao: ScanLogDao,
    private val userWhitelistDao: UserWhitelistDao
) : ViewModel() {

    /** Display name for the running app version. */
    val appVersion: String = runCatching {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "1.0.0"
    }.getOrDefault("1.0.0")

    /** Whether the APK Download Monitor foreground service is currently active. */
    private val _apkMonitorRunning = MutableStateFlow(false)
    val apkMonitorRunning: StateFlow<Boolean> = _apkMonitorRunning.asStateFlow()

    /** Start the APK Download Observer foreground service (user-initiated). */
    fun startApkMonitor() {
        runCatching { ApkDownloadObserverService.start(context) }
        _apkMonitorRunning.value = true
    }

    /** Stop the APK Download Observer foreground service. */
    fun stopApkMonitor() {
        runCatching { ApkDownloadObserverService.stop(context) }
        _apkMonitorRunning.value = false
    }

    /** Live count of scan log records — shown in the settings list. */
    val scanCount: StateFlow<Int> = scanLogDao.getScanCount()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    /** Live count of whitelist entries. */
    val whitelistCount: StateFlow<Int> = userWhitelistDao.getWhitelistCount()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    /** One-shot event: triggers a snackbar confirmation in the UI. */
    private val _toastMessage = MutableStateFlow<String?>(null)
    val toastMessage: StateFlow<String?> = _toastMessage.asStateFlow()

    /** Live status of the last backend connectivity test. */
    private val _connectionStatus = MutableStateFlow<ConnectionStatus>(ConnectionStatus.Idle)
    val connectionStatus: StateFlow<ConnectionStatus> = _connectionStatus.asStateFlow()

    /** Live ML metrics state. */
    private val _mlMetricsState = MutableStateFlow<MlMetricsState>(MlMetricsState.Idle)
    val mlMetricsState: StateFlow<MlMetricsState> = _mlMetricsState.asStateFlow()

    // ── Actions ───────────────────────────────────────────────────────────────

    /**
     * Ping the FastAPI backend's /health endpoint and update [connectionStatus].
     * Safe to call multiple times; a pending check is no-op until it resolves.
     */
    fun checkConnection() {
        if (_connectionStatus.value is ConnectionStatus.Checking) return
        viewModelScope.launch {
            _connectionStatus.value = ConnectionStatus.Checking
            try {
                val health = apiService.checkHealth()
                _connectionStatus.value = ConnectionStatus.Success(
                    "Connected  •  v${health.version}  •  ${health.vtRateLimitCallsPerMinute} req/min  •  queue: ${health.queueDepth}"
                )
            } catch (e: Exception) {
                _connectionStatus.value = ConnectionStatus.Failure(
                    e.localizedMessage ?: "Could not reach backend"
                )
            }
        }
    }

    /**
     * Fetch ML model comparison metrics from GET /api/v1/ml/status.
     * Updates [mlMetricsState] with the result.
     */
    fun fetchMlMetrics() {
        if (_mlMetricsState.value is MlMetricsState.Loading) return
        viewModelScope.launch {
            _mlMetricsState.value = MlMetricsState.Loading
            try {
                val status = apiService.getMlStatus()
                _mlMetricsState.value = MlMetricsState.Loaded(status)
            } catch (e: Exception) {
                _mlMetricsState.value = MlMetricsState.Failed(
                    e.localizedMessage ?: "Could not reach backend"
                )
            }
        }
    }

    /** Wipe all scan history rows. */
    fun clearScanHistory() = viewModelScope.launch {
        scanLogDao.clearAllScanLogs()
        _toastMessage.value = "Scan history cleared"
    }

    /** Wipe the entire whitelist. */
    fun clearWhitelist() = viewModelScope.launch {
        userWhitelistDao.clearWhitelist()
        _toastMessage.value = "Whitelist cleared"
    }

    /** Acknowledge the current toast so it isn't shown again. */
    fun clearToast() {
        _toastMessage.value = null
    }
}
