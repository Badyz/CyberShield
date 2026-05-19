package com.badruddin.fypcybershield.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.badruddin.fypcybershield.data.local.dao.ScanLogDao
import com.badruddin.fypcybershield.data.local.entity.ScanLogEntity
import com.badruddin.fypcybershield.domain.model.ScanResult
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

/** Filter options for the Scan History screen. */
enum class HistoryFilter(val label: String, val resultName: String?) {
    ALL("All", null),
    CLEAN("Clean", ScanResult.CLEAN.name),
    SUSPICIOUS("Suspicious", ScanResult.SUSPICIOUS.name),
    MALICIOUS("Malicious", ScanResult.MALICIOUS.name),
    ERROR("Error", ScanResult.ERROR.name)
}

@HiltViewModel
class ScanHistoryViewModel @Inject constructor(
    private val scanLogDao: ScanLogDao
) : ViewModel() {

    // Active filter chip — null means "All"
    private val _activeFilter = MutableStateFlow(HistoryFilter.ALL)
    val activeFilter: StateFlow<HistoryFilter> = _activeFilter.asStateFlow()

    /** Filtered scan log list, re-emitted every time the filter changes. */
    @OptIn(ExperimentalCoroutinesApi::class)
    val scanLogs: StateFlow<List<ScanLogEntity>> = _activeFilter
        .flatMapLatest { filter ->
            if (filter.resultName == null) {
                scanLogDao.getAllScanLogs()
            } else {
                scanLogDao.getScanLogsByResult(filter.resultName)
            }
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    // ── Actions ───────────────────────────────────────────────────────────────

    /** Switch the active result filter. */
    fun setFilter(filter: HistoryFilter) {
        _activeFilter.value = filter
    }

    /** Permanently delete a single log entry by row id. */
    fun deleteEntry(id: Long) = viewModelScope.launch {
        scanLogDao.deleteScanLogById(id)
    }

    /** Wipe the entire scan history (after user confirmation in the UI). */
    fun clearAllHistory() = viewModelScope.launch {
        scanLogDao.clearAllScanLogs()
    }
}
