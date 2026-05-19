package com.badruddin.fypcybershield.ui.screen.history

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.badruddin.fypcybershield.data.local.entity.ScanLogEntity
import com.badruddin.fypcybershield.domain.model.ScanResult
import com.badruddin.fypcybershield.ui.theme.CyberAmber
import com.badruddin.fypcybershield.ui.theme.CyberBackground
import com.badruddin.fypcybershield.ui.theme.CyberBlue
import com.badruddin.fypcybershield.ui.theme.CyberBorder
import com.badruddin.fypcybershield.ui.theme.CyberCyan
import com.badruddin.fypcybershield.ui.theme.CyberGreen
import com.badruddin.fypcybershield.ui.theme.CyberRed
import com.badruddin.fypcybershield.ui.theme.CyberSurface
import com.badruddin.fypcybershield.ui.theme.CyberSurfaceVariant
import com.badruddin.fypcybershield.ui.theme.CyberTextMuted
import com.badruddin.fypcybershield.ui.theme.CyberTextPrimary
import com.badruddin.fypcybershield.ui.theme.CyberTextSecondary
import com.badruddin.fypcybershield.ui.viewmodel.HistoryFilter
import com.badruddin.fypcybershield.ui.viewmodel.ScanHistoryViewModel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

// ─────────────────────────────────────────────────────────────────────────────
// ScanHistoryScreen
// ─────────────────────────────────────────────────────────────────────────────

@Composable
fun ScanHistoryScreen(
    viewModel: ScanHistoryViewModel = hiltViewModel()
) {
    val scanLogs     by viewModel.scanLogs.collectAsStateWithLifecycle()
    val activeFilter by viewModel.activeFilter.collectAsStateWithLifecycle()

    var showClearConfirm by remember { mutableStateOf(false) }

    if (showClearConfirm) {
        ClearHistoryDialog(
            onConfirm = {
                viewModel.clearAllHistory()
                showClearConfirm = false
            },
            onDismiss = { showClearConfirm = false }
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(CyberBackground)
    ) {
        // ── Top bar ──────────────────────────────────────────────────────────
        HistoryTopBar(
            resultCount  = scanLogs.size,
            onClearClick = { if (scanLogs.isNotEmpty()) showClearConfirm = true }
        )

        // ── Filter chips ─────────────────────────────────────────────────────
        FilterChipsRow(
            activeFilter = activeFilter,
            onFilterSelected = viewModel::setFilter
        )

        // ── Log list / empty state ───────────────────────────────────────────
        if (scanLogs.isEmpty()) {
            EmptyHistoryState(activeFilter = activeFilter)
        } else {
            LazyColumn(
                modifier       = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(
                    start  = 16.dp,
                    end    = 16.dp,
                    top    = 8.dp,
                    bottom = 32.dp
                ),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(scanLogs, key = { it.id }) { log ->
                    ScanLogCard(
                        log      = log,
                        onDelete = { viewModel.deleteEntry(log.id) }
                    )
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Top bar
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun HistoryTopBar(
    resultCount: Int,
    onClearClick: () -> Unit
) {
    Row(
        modifier              = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 20.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment     = Alignment.CenterVertically
    ) {
        Column {
            Text(
                text       = "Scan History",
                color      = CyberTextPrimary,
                fontSize   = 22.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                text     = "$resultCount record${if (resultCount != 1) "s" else ""}",
                color    = CyberTextSecondary,
                fontSize = 12.sp
            )
        }

        IconButton(onClick = onClearClick) {
            Icon(
                imageVector        = Icons.Rounded.DeleteForever,
                contentDescription = "Clear all history",
                tint               = if (resultCount > 0) CyberRed else CyberTextMuted,
                modifier           = Modifier.size(22.dp)
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Filter chips
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun FilterChipsRow(
    activeFilter: HistoryFilter,
    onFilterSelected: (HistoryFilter) -> Unit
) {
    LazyRow(
        contentPadding      = PaddingValues(horizontal = 16.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier            = Modifier.fillMaxWidth()
    ) {
        items(HistoryFilter.entries) { filter ->
            val selected = filter == activeFilter
            FilterChip(
                selected = selected,
                onClick  = { onFilterSelected(filter) },
                label    = { Text(filter.label, fontSize = 12.sp) },
                colors   = FilterChipDefaults.filterChipColors(
                    selectedContainerColor    = CyberCyan.copy(alpha = 0.20f),
                    selectedLabelColor        = CyberCyan,
                    containerColor            = CyberSurface,
                    labelColor                = CyberTextSecondary,
                ),
                border   = FilterChipDefaults.filterChipBorder(
                    enabled          = true,
                    selected         = selected,
                    selectedBorderColor = CyberCyan.copy(alpha = 0.50f),
                    borderColor      = CyberBorder
                )
            )
        }
    }

    Spacer(Modifier.height(8.dp))
}

// ─────────────────────────────────────────────────────────────────────────────
// Log card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ScanLogCard(
    log: ScanLogEntity,
    onDelete: () -> Unit
) {
    val result      = log.toScanResult()
    val resultColor = result.toColor()
    val resultIcon  = result.toIcon()

    Row(
        modifier          = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(CyberSurfaceVariant)
            .border(1.dp, CyberBorder.copy(alpha = 0.6f), RoundedCornerShape(12.dp))
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        // Result icon bubble
        Box(
            modifier         = Modifier
                .size(40.dp)
                .clip(CircleShape)
                .background(resultColor.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector        = resultIcon,
                contentDescription = null,
                tint               = resultColor,
                modifier           = Modifier.size(20.dp)
            )
        }

        Spacer(Modifier.width(12.dp))

        // Package name + timestamp
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text       = log.packageName,
                color      = CyberTextPrimary,
                fontSize   = 13.sp,
                fontWeight = FontWeight.Medium,
                maxLines   = 1,
                overflow   = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(3.dp))
            Text(
                text     = formatTimestamp(log.timestamp),
                color    = CyberTextMuted,
                fontSize = 11.sp
            )
        }

        Spacer(Modifier.width(8.dp))

        // Result badge
        Box(
            modifier         = Modifier
                .clip(RoundedCornerShape(4.dp))
                .background(resultColor.copy(alpha = 0.15f))
                .padding(horizontal = 6.dp, vertical = 3.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text          = result.name,
                color         = resultColor,
                fontSize      = 9.sp,
                fontWeight    = FontWeight.Bold,
                letterSpacing = 0.5.sp
            )
        }

        Spacer(Modifier.width(4.dp))

        // Delete button
        IconButton(
            onClick  = onDelete,
            modifier = Modifier.size(32.dp)
        ) {
            Icon(
                imageVector        = Icons.Rounded.Delete,
                contentDescription = "Delete entry",
                tint               = CyberTextMuted,
                modifier           = Modifier.size(16.dp)
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Empty state
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun EmptyHistoryState(activeFilter: HistoryFilter) {
    Box(
        modifier         = Modifier.fillMaxSize(),
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier            = Modifier.padding(32.dp)
        ) {
            Icon(
                imageVector        = Icons.Rounded.History,
                contentDescription = null,
                tint               = CyberTextMuted,
                modifier           = Modifier.size(64.dp)
            )
            Spacer(Modifier.height(16.dp))
            Text(
                text       = if (activeFilter == HistoryFilter.ALL) "No scan history" else "No ${activeFilter.label.lowercase()} scans",
                color      = CyberTextSecondary,
                fontSize   = 16.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text     = if (activeFilter == HistoryFilter.ALL)
                    "Run a Quick Scan from the Dashboard"
                else
                    "Try selecting a different filter",
                color    = CyberTextMuted,
                fontSize = 13.sp
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Clear history confirmation dialog
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ClearHistoryDialog(
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest  = onDismiss,
        containerColor    = CyberSurface,
        icon              = {
            Icon(
                imageVector        = Icons.Rounded.DeleteForever,
                contentDescription = null,
                tint               = CyberRed
            )
        },
        title   = { Text("Clear Scan History", color = CyberTextPrimary, fontWeight = FontWeight.Bold) },
        text    = { Text("All scan records will be permanently deleted. This cannot be undone.", color = CyberTextSecondary, fontSize = 14.sp) },
        confirmButton = {
            TextButton(onClick = onConfirm) {
                Text("Clear All", color = CyberRed, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = CyberTextSecondary)
            }
        }
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Extension helpers
// ─────────────────────────────────────────────────────────────────────────────

private fun ScanLogEntity.toScanResult(): ScanResult =
    runCatching { ScanResult.valueOf(threatResult) }.getOrDefault(ScanResult.ERROR)

private fun ScanResult.toColor() = when (this) {
    ScanResult.MALICIOUS  -> CyberRed
    ScanResult.SUSPICIOUS -> CyberAmber
    ScanResult.ERROR      -> CyberBlue
    ScanResult.CLEAN      -> CyberGreen
}

private fun ScanResult.toIcon(): ImageVector = when (this) {
    ScanResult.MALICIOUS  -> Icons.Rounded.GppBad
    ScanResult.SUSPICIOUS -> Icons.Rounded.Warning
    ScanResult.ERROR      -> Icons.Rounded.ErrorOutline
    ScanResult.CLEAN      -> Icons.Rounded.CheckCircle
}

private fun formatTimestamp(timestamp: Long): String {
    val sdf = SimpleDateFormat("MMM dd, yyyy  HH:mm", Locale.getDefault())
    return sdf.format(Date(timestamp))
}
