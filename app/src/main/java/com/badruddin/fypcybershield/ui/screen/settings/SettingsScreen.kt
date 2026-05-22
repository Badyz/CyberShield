package com.badruddin.fypcybershield.ui.screen.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.material.icons.rounded.Api
import androidx.compose.material.icons.rounded.AutoGraph
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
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
import com.badruddin.fypcybershield.data.remote.dto.MlStatusDto
import com.badruddin.fypcybershield.ui.theme.CyberSurface2
import com.badruddin.fypcybershield.ui.theme.CyberTextPrimary
import com.badruddin.fypcybershield.ui.theme.CyberTextSecondary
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
    val connectionStatus by viewModel.connectionStatus.collectAsStateWithLifecycle()
    val mlMetricsState   by viewModel.mlMetricsState.collectAsStateWithLifecycle()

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

            item { SectionDivider() }

            // ── ML Engine (Objective 2) ───────────────────────────────────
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

// ─────────────────────────────────────────────���───────────────────────────────
// ML Engine card — Objective 2: RF vs LR vs SVM comparison
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun MlEngineCard(
    state: MlMetricsState,
    onLoad: () -> Unit,
    modifier: Modifier = Modifier
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {

            // Header row
            Row(
                modifier          = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(38.dp)
                        .clip(CircleShape)
                        .background(CyberCyan.copy(alpha = 0.15f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector        = Icons.Rounded.AutoGraph,
                        contentDescription = null,
                        tint               = CyberCyan,
                        modifier           = Modifier.size(20.dp)
                    )
                }
                Spacer(modifier = Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text       = "Algorithm Comparison",
                        fontSize   = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color      = CyberTextPrimary
                    )
                    Text(
                        text     = "Random Forest  •  Logistic Regression  •  SVM",
                        fontSize = 11.sp,
                        color    = CyberTextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            when (state) {
                is MlMetricsState.Idle -> {
                    ActionButton(
                        label   = "Load Metrics",
                        color   = CyberCyan,
                        enabled = true,
                        onClick = onLoad
                    )
                }

                is MlMetricsState.Loading -> {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier  = Modifier.size(18.dp),
                            color     = CyberCyan,
                            strokeCap = StrokeCap.Round
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text     = "Fetching ML metrics…",
                            fontSize = 13.sp,
                            color    = CyberTextMuted
                        )
                    }
                }

                is MlMetricsState.Error -> {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector        = Icons.Rounded.ErrorOutline,
                            contentDescription = null,
                            tint               = CyberRed,
                            modifier           = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text     = state.message,
                            fontSize = 12.sp,
                            color    = CyberRed,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    ActionButton(
                        label   = "Retry",
                        color   = CyberAmber,
                        enabled = true,
                        onClick = onLoad
                    )
                }

                is MlMetricsState.Loaded -> {
                    MlMetricsTable(dto = state.dto)
                    Spacer(modifier = Modifier.height(8.dp))
                    ActionButton(
                        label   = "Refresh",
                        color   = CyberCyan,
                        enabled = true,
                        onClick = onLoad
                    )
                }
            }
        }
    }
}

@Composable
private fun MlMetricsTable(dto: MlStatusDto) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {

        // Dataset info
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            MetaBadge(label = "Dataset", value = "${dto.datasetSize} samples")
            MetaBadge(label = "Features", value = "${dto.featureCount} extracted")
            val trainedLabel = if (dto.isTrained) "Ready" else "Training…"
            val trainedColor = if (dto.isTrained) CyberGreen else CyberAmber
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(trainedColor.copy(alpha = 0.12f))
                    .border(0.5.dp, trainedColor.copy(alpha = 0.5f), RoundedCornerShape(6.dp))
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            ) {
                Text(text = trainedLabel, fontSize = 10.sp, color = trainedColor)
            }
        }

        Spacer(modifier = Modifier.height(4.dp))

        // Best model banner
        if (dto.isTrained && dto.bestModel.isNotBlank()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(CyberGreen.copy(alpha = 0.08f))
                    .border(0.5.dp, CyberGreen.copy(alpha = 0.3f), RoundedCornerShape(8.dp))
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector        = Icons.Rounded.CheckCircle,
                    contentDescription = null,
                    tint               = CyberGreen,
                    modifier           = Modifier.size(14.dp)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text       = "Best model: ${dto.bestModel}",
                    fontSize   = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color      = CyberGreen
                )
            }
            Spacer(modifier = Modifier.height(6.dp))
        }

        // Column headers
        if (dto.models.isNotEmpty()) {
            HorizontalDivider(color = CyberSurface2)
            Spacer(modifier = Modifier.height(4.dp))
            Row(modifier = Modifier.fillMaxWidth()) {
                Text("Model",     fontSize = 10.sp, color = CyberTextMuted, modifier = Modifier.weight(1.7f))
                Text("Acc",       fontSize = 10.sp, color = CyberTextMuted, modifier = Modifier.weight(0.7f))
                Text("Prec",      fontSize = 10.sp, color = CyberTextMuted, modifier = Modifier.weight(0.7f))
                Text("F1",        fontSize = 10.sp, color = CyberTextMuted, modifier = Modifier.weight(0.7f))
                Text("Train(ms)", fontSize = 10.sp, color = CyberTextMuted, modifier = Modifier.weight(1.1f))
            }
            Spacer(modifier = Modifier.height(4.dp))
            HorizontalDivider(color = CyberSurface2)
        }

        dto.models.forEach { model ->
            val isBest = model.modelName == dto.bestModel
            val rowColor = if (isBest) CyberGreen else CyberTextSecondary
            Spacer(modifier = Modifier.height(4.dp))
            Row(
                modifier          = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                // Shortened name
                val shortName = when {
                    model.modelName.contains("Forest")     -> "Rand. Forest"
                    model.modelName.contains("Logistic")   -> "Log. Reg."
                    model.modelName.contains("Vector")     -> "SVM"
                    else                                   -> model.modelName
                }
                Row(
                    modifier          = Modifier.weight(1.7f),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (isBest) {
                        Icon(
                            imageVector        = Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint               = CyberGreen,
                            modifier           = Modifier.size(10.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                    }
                    Text(
                        text       = shortName,
                        fontSize   = 11.sp,
                        fontWeight = if (isBest) FontWeight.SemiBold else FontWeight.Normal,
                        color      = rowColor
                    )
                }
                Text(
                    text     = "${(model.accuracy * 100).toInt()}%",
                    fontSize = 11.sp, color = rowColor,
                    modifier = Modifier.weight(0.7f)
                )
                Text(
                    text     = "${(model.precision * 100).toInt()}%",
                    fontSize = 11.sp, color = rowColor,
                    modifier = Modifier.weight(0.7f)
                )
                Text(
                    text     = "${(model.f1Score * 100).toInt()}%",
                    fontSize = 11.sp, color = rowColor,
                    modifier = Modifier.weight(0.7f)
                )
                Text(
                    text     = "${model.trainTimeMs.toInt()}",
                    fontSize = 11.sp, color = rowColor,
                    modifier = Modifier.weight(1.1f)
                )
            }
        }
    }
}

@Composable
private fun MetaBadge(label: String, value: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(text = label, fontSize = 9.sp,  color = CyberTextMuted)
        Text(text = value, fontSize = 11.sp, color = CyberCyan, fontWeight = FontWeight.SemiBold)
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
