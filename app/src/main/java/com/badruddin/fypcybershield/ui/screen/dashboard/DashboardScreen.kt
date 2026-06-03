package com.badruddin.fypcybershield.ui.screen.dashboard

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import android.content.Intent
import android.net.Uri
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.badruddin.fypcybershield.domain.model.ThreatSeverity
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
import com.badruddin.fypcybershield.ui.viewmodel.ActivityItem
import com.badruddin.fypcybershield.ui.viewmodel.DashboardViewModel
import com.badruddin.fypcybershield.ui.viewmodel.MaliciousAppInfo
import com.badruddin.fypcybershield.ui.viewmodel.ScanProgress
import com.badruddin.fypcybershield.ui.viewmodel.ScanState

// ─────────────────────────────────────────────────────────────────────────────
// DashboardScreen
// ─────────────────────────────────────────────────────────────────────────────

@Composable
fun DashboardScreen(
    viewModel: DashboardViewModel = hiltViewModel(),
    onNavigateToHistory: () -> Unit  = {},
    onNavigateToSettings: () -> Unit = {}
) {
    val scanState        by viewModel.scanState.collectAsStateWithLifecycle()
    val scanProgress     by viewModel.scanProgress.collectAsStateWithLifecycle()
    val errorMessage     by viewModel.errorMessage.collectAsStateWithLifecycle()
    val activityItems    by viewModel.activityItems.collectAsStateWithLifecycle()
    val threatCount      by viewModel.threatCount.collectAsStateWithLifecycle()
    val scanCount        by viewModel.scanCount.collectAsStateWithLifecycle()
    val lastScanTimeAgo  by viewModel.lastScanTimeAgo.collectAsStateWithLifecycle()
    val maliciousAppInfo by viewModel.maliciousAppInfo.collectAsStateWithLifecycle()

    val context           = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }

    // Show error messages as a snackbar
    LaunchedEffect(errorMessage) {
        if (errorMessage != null) {
            snackbarHostState.showSnackbar(errorMessage!!)
            viewModel.clearError()
        }
    }

    // ── Malicious-app uninstall dialog ────────────────────────────────────────
    maliciousAppInfo?.let { info ->
        MaliciousAppDialog(
            info      = info,
            onDismiss = viewModel::dismissMaliciousPrompt,
            onUninstall = {
                viewModel.onUninstallConfirmed()
                // Use ACTION_DELETE (works on all Android versions including 14)
                // Do NOT set EXTRA_RETURN_RESULT=true here — we're calling
                // startActivity(), not startActivityForResult(), so setting it
                // causes the system to silently discard the request on Android 12+.
                // Do NOT set FLAG_ACTIVITY_NEW_TASK — we are already in the
                // foreground (called from a button click) so this flag is not needed
                // and can cause the uninstall intent to be dropped on some OEM ROMs.
                val intent = Intent(
                    Intent.ACTION_DELETE,
                    Uri.fromParts("package", info.packageName, null)
                )
                context.startActivity(intent)
            }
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
            item {
                TopBar(
                    onNotificationsClick = { /* future */ },
                    onSettingsClick      = onNavigateToSettings
                )
            }

            // ── Status card ──────────────────────────────────────────────
            item {
                StatusCard(
                    scanState   = scanState,
                    threatCount = threatCount,
                    modifier    = Modifier.padding(horizontal = 16.dp)
                )
            }

            // ── Scan progress bar (only while scanning) ──────────────────
            if (scanProgress != null) {
                item {
                    ScanProgressSection(
                        scanProgress = scanProgress!!,
                        modifier     = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)
                    )
                }
            } else {
                item { Spacer(Modifier.height(28.dp)) }
            }

            // ── Quick scan button ────────────────────────────────────────
            item {
                QuickScanSection(
                    scanState = scanState,
                    onClick   = viewModel::startQuickScan
                )
            }

            item { Spacer(Modifier.height(28.dp)) }

            // ── Stats row ────────────────────────────────────────────────
            item {
                StatsRow(
                    threatCount     = threatCount,
                    lastScanTimeAgo = lastScanTimeAgo,
                    appsScanned     = scanCount,
                    modifier        = Modifier.padding(horizontal = 16.dp)
                )
            }

            item { Spacer(Modifier.height(28.dp)) }

            // ── Recent activity header ────────────────────────────────────
            item {
                RecentActivityHeader(
                    onSeeAllClick = onNavigateToHistory,
                    modifier      = Modifier.padding(horizontal = 16.dp)
                )
            }

            item { Spacer(Modifier.height(8.dp)) }

            // ── Activity items ────────────────────────────────────────────
            if (activityItems.isEmpty()) {
                item { EmptyActivityState() }
            } else {
                items(activityItems, key = { it.id }) { item ->
                    ActivityItemCard(
                        item     = item,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
                    )
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Scan Progress Section
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ScanProgressSection(
    scanProgress: ScanProgress,
    modifier: Modifier = Modifier
) {
    val progress = if (scanProgress.total > 0) {
        scanProgress.current.toFloat() / scanProgress.total.toFloat()
    } else 0f

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(CyberSurface)
            .border(1.dp, CyberCyan.copy(alpha = 0.25f), RoundedCornerShape(12.dp))
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Row(
            modifier              = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment     = Alignment.CenterVertically
        ) {
            Text(
                text       = "Scanning ${scanProgress.current} of ${scanProgress.total}",
                color      = CyberCyan,
                fontSize   = 13.sp,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text     = "${(progress * 100).toInt()}%",
                color    = CyberTextSecondary,
                fontSize = 12.sp
            )
        }

        Spacer(Modifier.height(8.dp))

        LinearProgressIndicator(
            progress      = { progress },
            modifier      = Modifier.fillMaxWidth(),
            color         = CyberCyan,
            trackColor    = CyberBorder,
            strokeCap     = StrokeCap.Round
        )

        Spacer(Modifier.height(6.dp))

        Text(
            text     = scanProgress.currentPackage,
            color    = CyberTextMuted,
            fontSize = 11.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Top Bar
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun TopBar(
    onNotificationsClick: () -> Unit,
    onSettingsClick: () -> Unit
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
                text          = "CyberShield",
                color         = CyberTextPrimary,
                fontSize      = 22.sp,
                fontWeight    = FontWeight.Bold,
                letterSpacing = 0.5.sp
            )
            Text(
                text     = "Your Digital Guardian",
                color    = CyberTextSecondary,
                fontSize = 12.sp
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onNotificationsClick) {
                Icon(
                    imageVector        = Icons.Rounded.Notifications,
                    contentDescription = "Notifications",
                    tint               = CyberTextSecondary,
                    modifier           = Modifier.size(22.dp)
                )
            }
            IconButton(onClick = onSettingsClick) {
                Icon(
                    imageVector        = Icons.Rounded.Settings,
                    contentDescription = "Settings",
                    tint               = CyberTextSecondary,
                    modifier           = Modifier.size(22.dp)
                )
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Status Card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun StatusCard(
    scanState: ScanState,
    threatCount: Int,
    modifier: Modifier = Modifier
) {
    val isScanning = scanState == ScanState.SCANNING

    val statusColor by animateColorAsState(
        targetValue   = when (scanState) {
            ScanState.THREATS_FOUND -> CyberRed
            ScanState.SCANNING      -> CyberCyan
            else                    -> CyberGreen
        },
        animationSpec = tween(600),
        label         = "statusColor"
    )

    val statusIcon: ImageVector = when (scanState) {
        ScanState.THREATS_FOUND -> Icons.Rounded.GppBad
        ScanState.SCANNING      -> Icons.Rounded.Security
        else                    -> Icons.Rounded.Shield
    }

    val statusTitle = when (scanState) {
        ScanState.IDLE          -> "Device Secure"
        ScanState.SCANNING      -> "Scanning…"
        ScanState.SECURE        -> "Device Secure"
        ScanState.THREATS_FOUND -> "Threats Found"
    }

    val statusSubtitle = when (scanState) {
        ScanState.IDLE          -> "All systems protected"
        ScanState.SCANNING      -> "Analysing installed applications"
        ScanState.SECURE        -> "All systems protected"
        ScanState.THREATS_FOUND -> "$threatCount threat${if (threatCount != 1) "s" else ""} require attention"
    }

    val infiniteTransition = rememberInfiniteTransition(label = "statusPulse")
    val iconScale by infiniteTransition.animateFloat(
        initialValue  = 1f,
        targetValue   = 1.15f,
        animationSpec = infiniteRepeatable(
            animation  = tween(700, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "iconScale"
    )

    Box(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(
                Brush.horizontalGradient(
                    listOf(
                        statusColor.copy(alpha = 0.18f),
                        statusColor.copy(alpha = 0.06f)
                    )
                )
            )
            .border(1.dp, statusColor.copy(alpha = 0.30f), RoundedCornerShape(16.dp))
            .padding(horizontal = 20.dp, vertical = 18.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(52.dp)
                    .scale(if (isScanning) iconScale else 1f)
                    .clip(CircleShape)
                    .background(statusColor.copy(alpha = 0.15f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector        = statusIcon,
                    contentDescription = null,
                    tint               = statusColor,
                    modifier           = Modifier.size(28.dp)
                )
            }

            Spacer(Modifier.width(16.dp))

            Column {
                Text(
                    text       = statusTitle,
                    color      = statusColor,
                    fontSize   = 18.sp,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text     = statusSubtitle,
                    color    = CyberTextSecondary,
                    fontSize = 13.sp
                )
            }

            Spacer(Modifier.weight(1f))

            Box(
                modifier = Modifier
                    .size(10.dp)
                    .clip(CircleShape)
                    .background(statusColor)
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Quick Scan Section  (pulsing rings + circular button)
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun QuickScanSection(
    scanState: ScanState,
    onClick: () -> Unit
) {
    val isScanning = scanState == ScanState.SCANNING

    Column(
        modifier            = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier         = Modifier.size(240.dp)
        ) {
            if (isScanning) {
                PulseRing(delayMs = 0,    color = CyberCyan, baseSize = 240.dp)
                PulseRing(delayMs = 700,  color = CyberCyan, baseSize = 240.dp)
                PulseRing(delayMs = 1400, color = CyberCyan, baseSize = 240.dp)
            } else {
                Box(
                    modifier = Modifier
                        .size(188.dp)
                        .clip(CircleShape)
                        .border(1.dp, CyberCyan.copy(alpha = 0.15f), CircleShape)
                )
                Box(
                    modifier = Modifier
                        .size(160.dp)
                        .clip(CircleShape)
                        .border(1.dp, CyberCyan.copy(alpha = 0.08f), CircleShape)
                )
            }

            ScanButton(
                isScanning = isScanning,
                scanState  = scanState,
                onClick    = onClick
            )
        }

        Spacer(Modifier.height(12.dp))

        Text(
            text       = if (isScanning) "Scanning…" else "Quick Scan",
            color      = CyberTextPrimary,
            fontSize   = 16.sp,
            fontWeight = FontWeight.SemiBold
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text     = if (isScanning) "Tap to stop" else "Tap to analyse your device",
            color    = CyberTextMuted,
            fontSize = 12.sp
        )
    }
}

@Composable
private fun PulseRing(delayMs: Int, color: Color, baseSize: androidx.compose.ui.unit.Dp) {
    val infiniteTransition = rememberInfiniteTransition(label = "pulse_$delayMs")

    val scale by infiniteTransition.animateFloat(
        initialValue  = 0.45f,
        targetValue   = 1f,
        animationSpec = infiniteRepeatable(
            animation  = tween(2100, delayMillis = delayMs, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "scale_$delayMs"
    )
    val alpha by infiniteTransition.animateFloat(
        initialValue  = 0.65f,
        targetValue   = 0f,
        animationSpec = infiniteRepeatable(
            animation  = tween(2100, delayMillis = delayMs, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "alpha_$delayMs"
    )

    Box(
        modifier = Modifier
            .size(baseSize)
            .scale(scale)
            .clip(CircleShape)
            .border(1.5.dp, color.copy(alpha = alpha), CircleShape)
    )
}

@Composable
private fun ScanButton(
    isScanning: Boolean,
    scanState: ScanState,
    onClick: () -> Unit
) {
    val infiniteTransition = rememberInfiniteTransition(label = "iconRot")
    val iconRotation by infiniteTransition.animateFloat(
        initialValue  = 0f,
        targetValue   = 360f,
        animationSpec = infiniteRepeatable(
            animation  = tween(1800, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "iconRotation"
    )

    val buttonColor by animateColorAsState(
        targetValue   = when (scanState) {
            ScanState.THREATS_FOUND -> CyberRed
            ScanState.SECURE        -> CyberGreen
            else                    -> CyberCyan
        },
        animationSpec = tween(600),
        label         = "btnColor"
    )

    val buttonIcon: ImageVector = when (scanState) {
        ScanState.SECURE        -> Icons.Rounded.CheckCircle
        ScanState.THREATS_FOUND -> Icons.Rounded.Warning
        else                    -> Icons.Rounded.Shield
    }

    Box(
        contentAlignment = Alignment.Center,
        modifier         = Modifier
            .size(128.dp)
            .clip(CircleShape)
            .background(
                Brush.radialGradient(
                    listOf(
                        buttonColor.copy(alpha = 0.30f),
                        buttonColor.copy(alpha = 0.10f)
                    )
                )
            )
            .border(2.dp, buttonColor.copy(alpha = 0.70f), CircleShape)
            .clickable(
                indication        = null,
                interactionSource = remember { MutableInteractionSource() },
                onClick           = onClick
            )
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(
                imageVector        = buttonIcon,
                contentDescription = if (isScanning) "Stop Scan" else "Start Scan",
                tint               = buttonColor,
                modifier           = Modifier
                    .size(42.dp)
                    .rotate(if (isScanning) iconRotation else 0f)
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text          = if (isScanning) "STOP" else "SCAN",
                color         = buttonColor,
                fontSize      = 11.sp,
                fontWeight    = FontWeight.Bold,
                letterSpacing = 2.sp
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Stats Row (3 mini info cards)
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun StatsRow(
    threatCount: Int,
    lastScanTimeAgo: String,
    appsScanned: Int,
    modifier: Modifier = Modifier
) {
    Row(
        modifier              = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        StatCard(
            label    = "Threats",
            value    = "$threatCount",
            accent   = if (threatCount > 0) CyberRed else CyberGreen,
            modifier = Modifier.weight(1f)
        )
        StatCard(
            label    = "Last Scan",
            value    = lastScanTimeAgo,
            accent   = CyberCyan,
            modifier = Modifier.weight(1f)
        )
        StatCard(
            label    = "Apps Scanned",
            value    = "$appsScanned",
            accent   = CyberBlue,
            modifier = Modifier.weight(1f)
        )
    }
}

@Composable
private fun StatCard(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier            = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(CyberSurface)
            .border(1.dp, CyberBorder, RoundedCornerShape(12.dp))
            .padding(horizontal = 12.dp, vertical = 14.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text       = value,
            color      = accent,
            fontSize   = 20.sp,
            fontWeight = FontWeight.Bold,
            maxLines   = 1,
            overflow   = TextOverflow.Ellipsis
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text     = label,
            color    = CyberTextMuted,
            fontSize = 11.sp
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Recent Activity
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun RecentActivityHeader(
    onSeeAllClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier              = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment     = Alignment.CenterVertically
        ) {
            Text(
                text       = "Recent Activity",
                color      = CyberTextPrimary,
                fontSize   = 16.sp,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text     = "See all",
                color    = CyberCyan,
                fontSize = 13.sp,
                modifier = Modifier.clickable(
                    indication        = null,
                    interactionSource = remember { MutableInteractionSource() },
                    onClick           = onSeeAllClick
                )
            )
        }
        Spacer(Modifier.height(8.dp))
        HorizontalDivider(color = CyberBorder, thickness = 1.dp)
    }
}

@Composable
private fun EmptyActivityState() {
    Box(
        modifier         = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 32.dp),
        contentAlignment = Alignment.Center
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(
                imageVector        = Icons.Rounded.Shield,
                contentDescription = null,
                tint               = CyberTextMuted,
                modifier           = Modifier.size(48.dp)
            )
            Spacer(Modifier.height(12.dp))
            Text(
                text       = "No scan history yet",
                color      = CyberTextSecondary,
                fontSize   = 14.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text     = "Run a Quick Scan to get started",
                color    = CyberTextMuted,
                fontSize = 12.sp
            )
        }
    }
}

@Composable
private fun ActivityItemCard(
    item: ActivityItem,
    modifier: Modifier = Modifier
) {
    val severityColor = item.severity.toColor()
    val severityIcon  = item.severity.toIcon()

    Row(
        modifier          = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(CyberSurfaceVariant)
            .border(1.dp, CyberBorder.copy(alpha = 0.6f), RoundedCornerShape(12.dp))
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier         = Modifier
                .size(40.dp)
                .clip(CircleShape)
                .background(severityColor.copy(alpha = 0.12f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector        = severityIcon,
                contentDescription = null,
                tint               = severityColor,
                modifier           = Modifier.size(20.dp)
            )
        }

        Spacer(Modifier.width(12.dp))

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text       = item.title,
                color      = CyberTextPrimary,
                fontSize   = 14.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text     = item.subtitle,
                color    = CyberTextSecondary,
                fontSize = 12.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        Spacer(Modifier.width(8.dp))

        Column(horizontalAlignment = Alignment.End) {
            Text(
                text     = item.timeAgo,
                color    = CyberTextMuted,
                fontSize = 11.sp
            )
            Spacer(Modifier.height(4.dp))
            Box(
                modifier         = Modifier
                    .clip(RoundedCornerShape(4.dp))
                    .background(severityColor.copy(alpha = 0.15f))
                    .padding(horizontal = 6.dp, vertical = 2.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text          = item.severity.name,
                    color         = severityColor,
                    fontSize      = 9.sp,
                    fontWeight    = FontWeight.Bold,
                    letterSpacing = 0.5.sp
                )
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Malicious App Uninstall Dialog
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun MaliciousAppDialog(
    info: MaliciousAppInfo,
    onDismiss: () -> Unit,
    onUninstall: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor   = CyberSurface,
        iconContentColor = CyberRed,
        icon = {
            Icon(
                imageVector        = Icons.Rounded.GppBad,
                contentDescription = null,
                modifier           = Modifier.size(40.dp),
                tint               = CyberRed
            )
        },
        title = {
            Text(
                text       = "⚠ Malicious App Detected",
                color      = CyberRed,
                fontWeight = FontWeight.Bold,
                fontSize   = 17.sp
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text  = "This app has been flagged as malicious by VirusTotal.",
                    color = CyberTextSecondary,
                    fontSize = 13.sp
                )
                Spacer(Modifier.height(4.dp))
                // Package name chip
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(CyberRed.copy(alpha = 0.10f))
                        .border(1.dp, CyberRed.copy(alpha = 0.30f), RoundedCornerShape(8.dp))
                        .padding(horizontal = 12.dp, vertical = 10.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text     = "Package",
                            color    = CyberTextMuted,
                            fontSize = 10.sp
                        )
                        Text(
                            text       = info.packageName,
                            color      = CyberTextPrimary,
                            fontSize   = 12.sp,
                            fontWeight = FontWeight.Medium,
                            maxLines   = 2,
                            overflow   = TextOverflow.Ellipsis
                        )
                        Spacer(Modifier.height(4.dp))
                        Row(
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text     = "Verdict",
                                color    = CyberTextMuted,
                                fontSize = 10.sp
                            )
                            Text(
                                text       = info.verdict,
                                color      = CyberRed,
                                fontSize   = 11.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        Row(
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text     = "Threat Score",
                                color    = CyberTextMuted,
                                fontSize = 10.sp
                            )
                            Text(
                                text       = "${info.threatScore.toInt()}%",
                                color      = CyberAmber,
                                fontSize   = 11.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    text     = "We strongly recommend uninstalling this app immediately to protect your device.",
                    color    = CyberTextMuted,
                    fontSize = 12.sp
                )
            }
        },
        confirmButton = {
            Button(
                onClick = onUninstall,
                colors  = ButtonDefaults.buttonColors(containerColor = CyberRed)
            ) {
                Text(
                    text       = "Uninstall Now",
                    fontWeight = FontWeight.Bold,
                    fontSize   = 13.sp
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(
                    text  = "Dismiss",
                    color = CyberTextSecondary
                )
            }
        }
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Extension helpers
// ─────────────────────────────────────────────────────────────────────────────

private fun ThreatSeverity.toColor(): Color = when (this) {
    ThreatSeverity.CRITICAL -> CyberRed
    ThreatSeverity.HIGH     -> CyberAmber
    ThreatSeverity.MEDIUM   -> Color(0xFFFFD600)
    ThreatSeverity.LOW      -> CyberBlue
}

private fun ThreatSeverity.toIcon(): ImageVector = when (this) {
    ThreatSeverity.CRITICAL -> Icons.Rounded.BugReport
    ThreatSeverity.HIGH     -> Icons.Rounded.GppBad
    ThreatSeverity.MEDIUM   -> Icons.Rounded.Wifi
    ThreatSeverity.LOW      -> Icons.Rounded.Link
}
