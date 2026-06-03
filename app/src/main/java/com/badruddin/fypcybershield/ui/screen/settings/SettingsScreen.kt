package com.badruddin.fypcybershield.ui.screen.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Api
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.badruddin.fypcybershield.ui.theme.CyberAmber
import com.badruddin.fypcybershield.ui.theme.CyberBackground
import com.badruddin.fypcybershield.ui.theme.CyberBorder
import com.badruddin.fypcybershield.ui.theme.CyberCyan
import com.badruddin.fypcybershield.ui.theme.CyberGreen
import com.badruddin.fypcybershield.ui.theme.CyberRed
import com.badruddin.fypcybershield.ui.theme.CyberSurface
import com.badruddin.fypcybershield.ui.theme.CyberSurfaceVariant
import com.badruddin.fypcybershield.ui.theme.CyberTextMuted
import com.badruddin.fypcybershield.ui.theme.CyberTextPrimary
import com.badruddin.fypcybershield.ui.theme.CyberTextSecondary
import com.badruddin.fypcybershield.data.remote.dto.ModelMetricsDto
import com.badruddin.fypcybershield.ui.viewmodel.ConnectionStatus
import com.badruddin.fypcybershield.ui.viewmodel.MlMetricsState
import com.badruddin.fypcybershield.ui.viewmodel.SettingsViewModel

// ─────────────────────────────────────────────────────────────────────────────
// SettingsScreen
// ─────────────────────────────────────────────────────────────────────────────

@Composable
fun SettingsScreen(
    viewModel: SettingsViewModel = hiltViewModel()
) {
    val scanCount        by viewModel.scanCount.collectAsStateWithLifecycle()
    val whitelistCount   by viewModel.whitelistCount.collectAsStateWithLifecycle()
    val toastMessage     by viewModel.toastMessage.collectAsStateWithLifecycle()
    val connectionStatus  by viewModel.connectionStatus.collectAsStateWithLifecycle()
    val mlMetricsState    by viewModel.mlMetricsState.collectAsStateWithLifecycle()
    val apkMonitorRunning by viewModel.apkMonitorRunning.collectAsStateWithLifecycle()

    val snackbarHostState = remember { SnackbarHostState() }

    var showClearHistoryDialog   by remember { mutableStateOf(false) }
    var showClearWhitelistDialog by remember { mutableStateOf(false) }

    // Show one-shot confirmation toasts
    LaunchedEffect(toastMessage) {
        if (toastMessage != null) {
            snackbarHostState.showSnackbar(toastMessage!!)
            viewModel.clearToast()
        }
    }

    // Dialogs
    if (showClearHistoryDialog) {
        ConfirmDialog(
            icon       = Icons.Rounded.DeleteForever,
            iconTint   = CyberRed,
            title      = "Clear Scan History",
            message    = "All $scanCount scan records will be permanently deleted.",
            confirmLabel = "Clear",
            confirmColor = CyberRed,
            onConfirm  = {
                viewModel.clearScanHistory()
                showClearHistoryDialog = false
            },
            onDismiss  = { showClearHistoryDialog = false }
        )
    }

    if (showClearWhitelistDialog) {
        ConfirmDialog(
            icon       = Icons.Rounded.Delete,
            iconTint   = CyberAmber,
            title      = "Clear Whitelist",
            message    = "All $whitelistCount whitelist entries will be removed. Apps and URLs will be scanned again.",
            confirmLabel = "Clear",
            confirmColor = CyberAmber,
            onConfirm  = {
                viewModel.clearWhitelist()
                showClearWhitelistDialog = false
            },
            onDismiss  = { showClearWhitelistDialog = false }
        )
    }

    Scaffold(
        containerColor = CyberBackground,
        snackbarHost   = { SnackbarHost(snackbarHostState) }
    ) { innerPadding ->
        LazyColumn(
            modifier       = Modifier
                .fillMaxSize()
                .padding(innerPadding),
            contentPadding = PaddingValues(bottom = 32.dp)
        ) {
            // ── Top bar ──────────────────────────────────────────────────
            item { SettingsTopBar() }

            // ── Connection ───────────────────────────────────────────────
            item { SectionHeader("Connection") }

            item {
                SettingsItem(
                    icon     = Icons.Rounded.Api,
                    iconTint = CyberCyan,
                    title    = "Backend URL",
                    subtitle = "http://10.0.2.2:8000",
                    trailing = null
                )
            }

            item {
                SettingsItem(
                    icon     = Icons.Rounded.Security,
                    iconTint = CyberGreen,
                    title    = "VirusTotal Integration",
                    subtitle = "Rate-limited: 4 req / 60 s (free tier)",
                    trailing = null
                )
            }

            // ── Check connection card ─────────────────────────────────────
            item {
                ConnectionTestCard(
                    status    = connectionStatus,
                    onCheck   = viewModel::checkConnection,
                    modifier  = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
                )
            }

            // ── APK Download Monitor toggle ───────────────────────────────
            item {
                SettingsItem(
                    icon     = Icons.Rounded.FolderOpen,
                    iconTint = if (apkMonitorRunning) CyberGreen else CyberTextMuted,
                    title    = "APK Download Monitor",
                    subtitle = if (apkMonitorRunning)
                        "Active — watching Downloads folder for new APKs"
                    else
                        "Inactive — tap Start to enable background scanning",
                    trailing = {
                        ActionButton(
                            label   = if (apkMonitorRunning) "Stop" else "Start",
                            color   = if (apkMonitorRunning) CyberRed else CyberGreen,
                            onClick = {
                                if (apkMonitorRunning) viewModel.stopApkMonitor()
                                else viewModel.startApkMonitor()
                            }
                        )
                    }
                )
            }

            item { SectionDivider() }

            // ── ML Detection Engine (Objective 2) ────────────────────────
            item { SectionHeader("ML Detection Engine") }

            item {
                MlEngineCard(
                    state    = mlMetricsState,
                    onLoad   = viewModel::fetchMlMetrics,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
                )
            }

            item { SectionDivider() }

            // ── Data Management ──────────────────────────────────────────
            item { SectionHeader("Data Management") }

            item {
                SettingsItem(
                    icon     = Icons.Rounded.History,
                    iconTint = CyberCyan,
                    title    = "Scan History",
                    subtitle = "$scanCount record${if (scanCount != 1) "s" else ""}",
                    trailing = {
                        ActionButton(
                            label = "Clear",
                            color = CyberRed,
                            onClick = { if (scanCount > 0) showClearHistoryDialog = true }
                        )
                    }
                )
            }

            item {
                SettingsItem(
                    icon     = Icons.Rounded.VerifiedUser,
                    iconTint = CyberGreen,
                    title    = "Whitelist",
                    subtitle = "$whitelistCount entr${if (whitelistCount != 1) "ies" else "y"}",
                    trailing = {
                        ActionButton(
                            label = "Clear",
                            color = CyberAmber,
                            onClick = { if (whitelistCount > 0) showClearWhitelistDialog = true }
                        )
                    }
                )
            }

            item { SectionDivider() }

            // ── About ────────────────────────────────────────────────────
            item { SectionHeader("About") }

            item {
                SettingsItem(
                    icon     = Icons.Rounded.Info,
                    iconTint = CyberCyan,
                    title    = "App Version",
                    subtitle = viewModel.appVersion,
                    trailing = null
                )
            }

            item {
                SettingsItem(
                    icon     = Icons.Rounded.Code,
                    iconTint = CyberGreen,
                    title    = "Developer",
                    subtitle = "Badruddin — Final Year Project",
                    trailing = null
                )
            }

            item {
                SettingsItem(
                    icon     = Icons.Rounded.Security,
                    iconTint = CyberCyan,
                    title    = "CyberShield",
                    subtitle = "Mobile threat detection & analysis",
                    trailing = null
                )
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ML Engine card — Objective 2 algorithm comparison table
// ─────────────────��───────────────────────────────────────────────────────────

@Composable
private fun MlEngineCard(
    state   : MlMetricsState,
    onLoad  : () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(CyberSurfaceVariant)
            .border(1.dp, CyberBorder, RoundedCornerShape(12.dp))
            .padding(16.dp)
    ) {
        // Header row
        Row(
            modifier              = Modifier.fillMaxWidth(),
            verticalAlignment     = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Algorithm Comparison", color = CyberTextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                Text("RF vs LR vs SVM accuracy & speed", color = CyberTextMuted, fontSize = 12.sp)
            }
            ActionButton(
                label   = if (state is MlMetricsState.Loading) "…" else "Load",
                color   = CyberCyan,
                onClick = onLoad,
                enabled = state !is MlMetricsState.Loading
            )
        }

        when (state) {
            is MlMetricsState.Idle    -> { /* nothing shown until user taps Load */ }
            is MlMetricsState.Loading -> {
                Spacer(Modifier.height(12.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), color = CyberCyan, strokeWidth = 2.dp)
                    Spacer(Modifier.width(8.dp))
                    Text("Training models…", color = CyberTextMuted, fontSize = 12.sp)
                }
            }
            is MlMetricsState.Failed  -> {
                Spacer(Modifier.height(10.dp))
                Text(state.message, color = CyberRed, fontSize = 12.sp)
            }
            is MlMetricsState.Loaded  -> {
                Spacer(Modifier.height(12.dp))

                // Best model banner
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(CyberCyan.copy(alpha = 0.1f))
                        .border(1.dp, CyberCyan.copy(alpha = 0.3f), RoundedCornerShape(8.dp))
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Rounded.CheckCircle, null, tint = CyberCyan, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Best model: ${state.data.bestModel}", color = CyberCyan, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }

                Spacer(Modifier.height(10.dp))

                // Column headers
                Row(modifier = Modifier.fillMaxWidth()) {
                    Text("Model", color = CyberTextMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1.4f))
                    Text("Acc",   color = CyberTextMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(0.8f))
                    Text("Prec",  color = CyberTextMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(0.8f))
                    Text("F1",    color = CyberTextMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(0.8f))
                    Text("Train", color = CyberTextMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(0.9f))
                }

                Spacer(Modifier.height(4.dp))
                HorizontalDivider(color = CyberBorder, thickness = 1.dp)

                state.data.models.forEach { model ->
                    Spacer(Modifier.height(6.dp))
                    MlMetricRow(model = model, isBest = model.name == state.data.bestModel)
                }
            }
        }
    }
}

@Composable
private fun MlMetricRow(model: ModelMetricsDto, isBest: Boolean) {
    val rowColor = if (isBest) CyberCyan else CyberTextSecondary
    Row(
        modifier          = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text       = model.name.replace("Forest", "F.").replace("Regression", "Reg.").replace("LinearSVC", "SVM"),
            color      = rowColor,
            fontSize   = 11.sp,
            fontWeight = if (isBest) FontWeight.SemiBold else FontWeight.Normal,
            modifier   = Modifier.weight(1.4f)
        )
        Text("${(model.accuracy  * 100).toInt()}%", color = rowColor, fontSize = 11.sp, modifier = Modifier.weight(0.8f))
        Text("${(model.precision * 100).toInt()}%", color = rowColor, fontSize = 11.sp, modifier = Modifier.weight(0.8f))
        Text("${(model.f1Score   * 100).toInt()}%", color = rowColor, fontSize = 11.sp, modifier = Modifier.weight(0.8f))
        Text("${model.trainTimeMs}ms",              color = rowColor, fontSize = 11.sp, modifier = Modifier.weight(0.9f))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Connection test card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ConnectionTestCard(
    status: ConnectionStatus,
    onCheck: () -> Unit,
    modifier: Modifier = Modifier
) {
    val isChecking = status is ConnectionStatus.Checking

    val borderColor = when (status) {
        is ConnectionStatus.Success -> CyberGreen.copy(alpha = 0.45f)
        is ConnectionStatus.Failure -> CyberRed.copy(alpha = 0.45f)
        is ConnectionStatus.Checking -> CyberCyan.copy(alpha = 0.35f)
        else                         -> CyberBorder
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(CyberSurfaceVariant)
            .border(1.dp, borderColor, RoundedCornerShape(12.dp))
            .padding(horizontal = 16.dp, vertical = 14.dp)
    ) {
        // ── Title row ────────────────────────────────────────────────────
        Row(
            modifier          = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier         = Modifier
                    .size(38.dp)
                    .clip(CircleShape)
                    .background(CyberCyan.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center
            ) {
                if (isChecking) {
                    CircularProgressIndicator(
                        modifier   = Modifier.size(20.dp),
                        color      = CyberCyan,
                        strokeWidth = 2.dp,
                        strokeCap  = StrokeCap.Round
                    )
                } else {
                    Icon(
                        imageVector        = Icons.Rounded.Wifi,
                        contentDescription = null,
                        tint               = CyberCyan,
                        modifier           = Modifier.size(18.dp)
                    )
                }
            }

            Spacer(Modifier.width(14.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text       = "Check Connection",
                    color      = CyberTextPrimary,
                    fontSize   = 14.sp,
                    fontWeight = FontWeight.Medium
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text     = if (isChecking) "Pinging backend…" else "Test the link to your FastAPI server",
                    color    = CyberTextMuted,
                    fontSize = 12.sp
                )
            }

            Spacer(Modifier.width(8.dp))

            ActionButton(
                label   = if (isChecking) "…" else "Test",
                color   = CyberCyan,
                onClick = onCheck,
                enabled = !isChecking
            )
        }

        // ── Result banner (only when status is not Idle) ─────────────────
        if (status !is ConnectionStatus.Idle) {
            Spacer(Modifier.height(12.dp))

            val (resultColor, resultIcon, resultText) = when (status) {
                is ConnectionStatus.Success  -> Triple(CyberGreen,  Icons.Rounded.CheckCircle,  status.message)
                is ConnectionStatus.Failure  -> Triple(CyberRed,    Icons.Rounded.ErrorOutline, status.message)
                is ConnectionStatus.Checking -> Triple(CyberCyan,   Icons.Rounded.Wifi,         "Connecting to http://10.0.2.2:8000 …")
                else                         -> Triple(CyberTextMuted, Icons.Rounded.Wifi,       "")
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(resultColor.copy(alpha = 0.10f))
                    .border(1.dp, resultColor.copy(alpha = 0.25f), RoundedCornerShape(8.dp))
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.Top
            ) {
                Icon(
                    imageVector        = resultIcon,
                    contentDescription = null,
                    tint               = resultColor,
                    modifier           = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text     = resultText,
                    color    = resultColor,
                    fontSize = 12.sp,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Top bar
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun SettingsTopBar() {
    Row(
        modifier          = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 20.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column {
            Text(
                text       = "Settings",
                color      = CyberTextPrimary,
                fontSize   = 22.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                text     = "App configuration & data",
                color    = CyberTextSecondary,
                fontSize = 12.sp
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Section header + divider
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun SectionHeader(title: String) {
    Text(
        text     = title.uppercase(),
        color    = CyberCyan,
        fontSize = 11.sp,
        fontWeight = FontWeight.Bold,
        letterSpacing = 1.sp,
        modifier = Modifier.padding(horizontal = 20.dp, vertical = 12.dp)
    )
}

@Composable
private fun SectionDivider() {
    HorizontalDivider(
        color     = CyberBorder,
        thickness = 1.dp,
        modifier  = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Settings item row
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun SettingsItem(
    icon: ImageVector,
    iconTint: Color,
    title: String,
    subtitle: String,
    trailing: (@Composable () -> Unit)?
) {
    Row(
        modifier          = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(CyberSurfaceVariant)
            .border(1.dp, CyberBorder.copy(alpha = 0.5f), RoundedCornerShape(12.dp))
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier         = Modifier
                .size(38.dp)
                .clip(CircleShape)
                .background(iconTint.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector        = icon,
                contentDescription = null,
                tint               = iconTint,
                modifier           = Modifier.size(18.dp)
            )
        }

        Spacer(Modifier.width(14.dp))

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text       = title,
                color      = CyberTextPrimary,
                fontSize   = 14.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text     = subtitle,
                color    = CyberTextMuted,
                fontSize = 12.sp
            )
        }

        if (trailing != null) {
            Spacer(Modifier.width(8.dp))
            trailing()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Action button (small label button inside a settings item)
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ActionButton(
    label: String,
    color: Color,
    onClick: () -> Unit,
    enabled: Boolean = true
) {
    val effectiveColor = if (enabled) color else CyberTextMuted
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(effectiveColor.copy(alpha = 0.12f))
            .border(1.dp, effectiveColor.copy(alpha = 0.35f), RoundedCornerShape(6.dp))
            .clickable(
                enabled           = enabled,
                indication        = null,
                interactionSource = remember { MutableInteractionSource() },
                onClick           = onClick
            )
            .padding(horizontal = 12.dp, vertical = 6.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text       = label,
            color      = effectiveColor,
            fontSize   = 12.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Confirmation dialog
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ConfirmDialog(
    icon: ImageVector,
    iconTint: Color,
    title: String,
    message: String,
    confirmLabel: String,
    confirmColor: Color,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor   = CyberSurface,
        icon             = { Icon(icon, contentDescription = null, tint = iconTint) },
        title   = { Text(title, color = CyberTextPrimary, fontWeight = FontWeight.Bold) },
        text    = { Text(message, color = CyberTextSecondary, fontSize = 14.sp) },
        confirmButton = {
            TextButton(onClick = onConfirm) {
                Text(confirmLabel, color = confirmColor, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = CyberTextSecondary)
            }
        }
    )
}
