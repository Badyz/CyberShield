package com.badruddin.fypcybershield.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.badruddin.fypcybershield.data.local.dao.UserWhitelistDao
import com.badruddin.fypcybershield.data.local.entity.UserWhitelistEntity
import com.badruddin.fypcybershield.domain.model.WhitelistType
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class WhitelistViewModel @Inject constructor(
    private val userWhitelistDao: UserWhitelistDao
) : ViewModel() {

    /** All whitelist entries, sorted alphabetically. */
    val entries: StateFlow<List<UserWhitelistEntity>> =
        userWhitelistDao.getAllWhitelistEntries()
            .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    /** Error message to show in the UI (e.g. duplicate entry). */
    private val _errorMessage = MutableStateFlow<String?>(null)
    val errorMessage: StateFlow<String?> = _errorMessage.asStateFlow()

    // ── Actions ───────────────────────────────────────────────────────────────

    /**
     * Add a new identifier to the whitelist.
     * If the entry already exists, shows an error.
     * @param identifier Package name (e.g. "com.whatsapp") or full URL.
     * @param type       [WhitelistType.APP] or [WhitelistType.URL].
     */
    fun addEntry(identifier: String, type: WhitelistType) {
        val trimmed = identifier.trim()
        if (trimmed.isBlank()) {
            _errorMessage.value = "Identifier cannot be empty"
            return
        }
        viewModelScope.launch {
            val rowId = userWhitelistDao.addToWhitelist(
                UserWhitelistEntity(identifierString = trimmed, type = type.name)
            )
            if (rowId == -1L) {
                _errorMessage.value = "\"$trimmed\" is already whitelisted"
            }
        }
    }

    /** Remove an entry by its primary-key row id. */
    fun removeById(id: Long) = viewModelScope.launch {
        userWhitelistDao.removeById(id)
    }

    /** Dismiss any active error message. */
    fun clearError() {
        _errorMessage.value = null
    }
}
