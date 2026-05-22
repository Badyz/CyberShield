package com.badruddin.fypcybershield.ui.screen.urlscanner

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.ReportProblem
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.badruddin.fypcybershield.ui.theme.CyberAmber
import com.badruddin.fypcybershield.ui.theme.CyberBackground
import com.badruddin.fypcybershield.ui.theme.CyberCyan
import com.badruddin.fypcybershield.ui.theme.CyberGreen
import com.badruddin.fypcybershield.ui.theme.CyberRed
import com.badruddin.fypcybershield.ui.theme.CyberSurface
import com.badruddin.fypcybershield.ui.theme.CyberSurface2
import com.badruddin.fypcybershield.ui.theme.CyberTextMuted
import com.badruddin.fypcybershield.ui.theme.CyberTextPrimary
import com.badruddin.fypcybershield.ui.theme.CyberTextSecondary
import com.badruddin.fypcybershield.ui.viewmodel.UrlScanResult
import com.badruddin.fypcybershield.ui.viewmodel.UrlScanState
import com.badruddin.fypcybershield.ui.viewmodel.UrlScannerViewModel

// ──────────────────────────────────────────────────────────────────────────���──
// Root screen
// ─────────────────────────────────────────────────────────────────────────────

@Composable
fun UrlScannerScreen(
    viewModel: UrlScannerViewModel = hiltViewModel()
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    var urlInput by remember { mutableStateOf("") }
    val keyboard = LocalSoftwareKeyboardController.current

    fun triggerScan() {
        keyboard?.hide()
        viewModel.scanUrl(urlInput)
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(CyberBackground),
        contentPadding    = PaddingValues(bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(0.dp)
    ) {
        // ── Top bar ─────────────────────────────────────────────────────────
        item {
            UrlScannerTopBar()
        }

        // ── Input card ───────────────────────────────────────────────────────
        item {
            InputCard(
                value        = urlInput,
                onValueChange = { urlInput = it },
                onScan       = { triggerScan() },
                isScanning   = uiState is UrlScanState.Scanning,
                modifier     = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
            )
        }

        // ── Scanning state ───────────────────────────────────────────────────
        item {
            AnimatedVisibility(
                visible = uiState is UrlScanState.Scanning,
                enter = fadeIn() + slideInVertically(),
                exit  = fadeOut()
            ) {
                ScanningCard(modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
            }
        }

        // ── Error state ──────────────────────────────────────────────────────
        if (uiState is UrlScanState.Error) {
            item {
                ErrorCard(
                    message  = (uiState as UrlScanState.Error).message,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
                )
            }
        }

        // ── Success state ────────────────────────────────────────────────────
        if (uiState is UrlScanState.Success) {
            val result = (uiState as UrlScanState.Success).result

            item {
                AnimatedVisibility(
                    visible = true,
                    enter = fadeIn(tween(400)) + slideInVertically(tween(400))
                ) {
                    VerdictCard(
                        result   = result,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
                    )
                }
            }

            // ML features (only when backend responded)
            if (result.mlFeatures != null) {
                item {
                    AnimatedVisibility(visible = true, enter = fadeIn(tween(600))) {
                        MlFeaturesCard(
                            features = result.mlFeatures,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
                        )
                    }
                }
            }

            // Heuristic flags
            item {
                AnimatedVisibility(visible = true, enter = fadeIn(tween(700))) {
                    HeuristicCard(
                        score    = result.heuristicScore,
                        flags    = result.heuristicFlags,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
                    )
                }
            }

            // Action buttons
            item {
                AnimatedVisibility(visible = true, enter = fadeIn(tween(800))) {
                    ActionRow(
                        result    = result,
                        onWhitelist = { viewModel.whitelistCurrentUrl() },
                        onReset   = {
                            urlInput = ""
                            viewModel.reset()
                        },
                        modifier  = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
                    )
                }
            }
        }

        // ── Idle placeholder ─────────────────────────────────────────────────
        if (uiState is UrlScanState.Idle) {
            item {
                IdlePlaceholder(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 24.dp)
                )
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Top bar
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun UrlScannerTopBar() {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp, vertical = 16.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(CircleShape)
                .background(CyberCyan.copy(alpha = 0.15f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector        = Icons.Rounded.Language,
                contentDescription = null,
                tint               = CyberCyan,
                modifier           = Modifier.size(22.dp)
            )
        }

        Spacer(modifier = Modifier.width(12.dp))

        Column {
            Text(
                text       = "URL Scanner",
                fontSize   = 20.sp,
                fontWeight = FontWeight.Bold,
                color      = CyberTextPrimary
            )
            Text(
                text     = "ML phishing detection + heuristic analysis",
                fontSize = 12.sp,
                color    = CyberTextMuted
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Input card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun InputCard(
    value: String,
    onValueChange: (String) -> Unit,
    onScan: () -> Unit,
    isScanning: Boolean,
    modifier: Modifier = Modifier
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            OutlinedTextField(
                value         = value,
                onValueChange = onValueChange,
                label         = { Text("Paste a URL here", color = CyberTextMuted) },
                placeholder   = { Text("e.g. https://suspicious-login.com", color = CyberTextMuted) },
                modifier      = Modifier.fillMaxWidth(),
                singleLine    = true,
                leadingIcon   = {
                    Icon(
                        imageVector        = Icons.Rounded.Language,
                        contentDescription = null,
                        tint               = CyberCyan,
                        modifier           = Modifier.size(20.dp)
                    )
                },
                trailingIcon  = {
                    if (value.isNotEmpty()) {
                        IconButton(onClick = { onValueChange("") }) {
                            Icon(
                                imageVector        = Icons.Rounded.Close,
                                contentDescription = "Clear",
                                tint               = CyberTextMuted,
                                modifier           = Modifier.size(18.dp)
                            )
                        }
                    }
                },
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Uri,
                    imeAction    = ImeAction.Search
                ),
                keyboardActions = KeyboardActions(onSearch = { onScan() }),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor   = CyberCyan,
                    unfocusedBorderColor = CyberSurface2,
                    focusedLabelColor    = CyberCyan,
                    cursorColor          = CyberCyan,
                    focusedTextColor     = CyberTextPrimary,
                    unfocusedTextColor   = CyberTextPrimary
                )
            )

            Spacer(modifier = Modifier.height(12.dp))

            Button(
                onClick  = onScan,
                enabled  = !isScanning && value.isNotBlank(),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                shape  = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor         = CyberCyan,
                    contentColor           = CyberBackground,
                    disabledContainerColor = CyberSurface2,
                    disabledContentColor   = CyberTextMuted
                )
            ) {
                if (isScanning) {
                    CircularProgressIndicator(
                        modifier  = Modifier.size(20.dp),
                        color     = CyberBackground,
                        strokeCap = StrokeCap.Round
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Analysing…", fontWeight = FontWeight.SemiBold)
                } else {
                    Icon(
                        imageVector        = Icons.Rounded.Search,
                        contentDescription = null,
                        modifier           = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Analyse Link", fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Scanning card (animated loading)
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ScanningCard(modifier: Modifier = Modifier) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp)
    ) {
        Column(
            modifier            = Modifier
                .padding(20.dp)
                .fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            CircularProgressIndicator(
                color     = CyberCyan,
                strokeCap = StrokeCap.Round,
                modifier  = Modifier.size(40.dp)
            )
            Text(
                text       = "Running analysis…",
                fontSize   = 15.sp,
                fontWeight = FontWeight.Medium,
                color      = CyberTextPrimary
            )
            Text(
                text     = "Querying ML backend + local heuristic engine",
                fontSize = 12.sp,
                color    = CyberTextMuted
            )
            LinearProgressIndicator(
                modifier     = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp)),
                color        = CyberCyan,
                trackColor   = CyberSurface2,
                strokeCap    = StrokeCap.Round
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Error card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ErrorCard(message: String, modifier: Modifier = Modifier) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors   = CardDefaults.cardColors(containerColor = CyberRed.copy(alpha = 0.12f)),
        shape    = RoundedCornerShape(16.dp)
    ) {
        Row(
            modifier          = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector        = Icons.Rounded.ReportProblem,
                contentDescription = null,
                tint               = CyberRed,
                modifier           = Modifier.size(22.dp)
            )
            Spacer(modifier = Modifier.width(12.dp))
            Text(text = message, color = CyberRed, fontSize = 14.sp)
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Verdict card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun VerdictCard(result: UrlScanResult, modifier: Modifier = Modifier) {
    val verdictColor = when (result.finalVerdict) {
        "PHISHING"   -> CyberRed
        "SUSPICIOUS" -> CyberAmber
        else         -> CyberGreen
    }
    val verdictIcon: ImageVector = when (result.finalVerdict) {
        "PHISHING"   -> Icons.Rounded.GppBad
        "SUSPICIOUS" -> Icons.Rounded.Warning
        else         -> Icons.Rounded.CheckCircle
    }
    val verdictLabel = when (result.finalVerdict) {
        "PHISHING"   -> "PHISHING DETECTED"
        "SUSPICIOUS" -> "SUSPICIOUS URL"
        else         -> "URL APPEARS SAFE"
    }
    val verdictSubtitle = when (result.finalVerdict) {
        "PHISHING"   -> "This URL shows strong phishing indicators"
        "SUSPICIOUS" -> "This URL has some risk factors — proceed with caution"
        else         -> "No significant phishing indicators found"
    }

    val confidenceAnim by animateFloatAsState(
        targetValue  = result.finalConfidence.toFloat(),
        animationSpec = tween(800),
        label        = "confidence"
    )

    Card(
        modifier = modifier.fillMaxWidth(),
        colors   = CardDefaults.cardColors(
            containerColor = verdictColor.copy(alpha = 0.10f)
        ),
        shape  = RoundedCornerShape(16.dp),
        border = androidx.compose.foundation.BorderStroke(
            width = 1.dp,
            color = verdictColor.copy(alpha = 0.35f)
        )
    ) {
        Column(modifier = Modifier.padding(20.dp)) {

            // Icon + verdict label row
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(52.dp)
                        .clip(CircleShape)
                        .background(verdictColor.copy(alpha = 0.18f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector        = verdictIcon,
                        contentDescription = null,
                        tint               = verdictColor,
                        modifier           = Modifier.size(30.dp)
                    )
                }

                Spacer(modifier = Modifier.width(14.dp))

                Column {
                    Text(
                        text       = verdictLabel,
                        fontSize   = 18.sp,
                        fontWeight = FontWeight.Bold,
                        color      = verdictColor
                    )
                    Text(
                        text     = verdictSubtitle,
                        fontSize = 12.sp,
                        color    = CyberTextSecondary
                    )
                }
            }

            Spacer(modifier = Modifier.height(16.dp))
            HorizontalDivider(color = verdictColor.copy(alpha = 0.2f))
            Spacer(modifier = Modifier.height(14.dp))

            // Confidence bar
            Row(
                modifier          = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text       = "Confidence",
                    fontSize   = 12.sp,
                    color      = CyberTextMuted,
                    modifier   = Modifier.width(80.dp)
                )
                LinearProgressIndicator(
                    progress     = { confidenceAnim },
                    modifier     = Modifier
                        .weight(1f)
                        .height(8.dp)
                        .clip(RoundedCornerShape(8.dp)),
                    color        = verdictColor,
                    trackColor   = CyberSurface2,
                    strokeCap    = StrokeCap.Round
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text       = "${(result.finalConfidence * 100).toInt()}%",
                    fontSize   = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color      = verdictColor,
                    modifier   = Modifier.width(40.dp)
                )
            }

            // Host + backend badge row
            Spacer(modifier = Modifier.height(14.dp))

            Row(
                modifier          = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (result.host != null) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(CyberSurface2)
                            .padding(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Text(
                            text     = result.host,
                            fontSize = 11.sp,
                            color    = CyberCyan,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                }

                // Backend availability badge
                val badgeColor = if (result.isBackendAvailable) CyberGreen else CyberAmber
                val badgeText  = if (result.isBackendAvailable) "ML + Heuristic" else "Heuristic Only"
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(badgeColor.copy(alpha = 0.15f))
                        .border(0.5.dp, badgeColor.copy(alpha = 0.5f), RoundedCornerShape(6.dp))
                        .padding(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Text(text = badgeText, fontSize = 10.sp, color = badgeColor)
                }

                if (result.isWhitelisted) {
                    Spacer(modifier = Modifier.width(8.dp))
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(CyberCyan.copy(alpha = 0.12f))
                            .border(0.5.dp, CyberCyan.copy(alpha = 0.4f), RoundedCornerShape(6.dp))
                            .padding(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Text(text = "Whitelisted", fontSize = 10.sp, color = CyberCyan)
                    }
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ML features card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun MlFeaturesCard(
    features: Map<String, Int>,
    modifier: Modifier = Modifier
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            SectionHeader(
                title    = "ML Feature Analysis",
                subtitle = "Feature vector extracted from URL"
            )
            Spacer(modifier = Modifier.height(12.dp))

            // Render each feature as a row
            val featureLabels = mapOf(
                "is_https"             to Triple("HTTPS Protocol",           Icons.Rounded.Lock,    true),
                "has_ip_in_domain"     to Triple("IP in Hostname",           Icons.Rounded.Language, false),
                "has_at_symbol"        to Triple("@ Symbol Present",         Icons.Rounded.Language, false),
                "has_double_slash"     to Triple("Double Slash (//) Trick",  Icons.Rounded.Language, false),
                "subdomain_count"      to Triple("Subdomain Count",          Icons.Rounded.Language, false),
                "has_hyphen_in_domain" to Triple("Hyphen in Domain",         Icons.Rounded.Language, false),
                "has_suspicious_path"  to Triple("Suspicious Keywords",      Icons.Rounded.Language, false),
                "is_url_shortener"     to Triple("URL Shortener",            Icons.Rounded.Language, false),
                "url_length"           to Triple("URL Length",               Icons.Rounded.Language, false),
                "domain_length"        to Triple("Domain Length",            Icons.Rounded.Language, false)
            )

            features.entries.forEachIndexed { index, (key, value) ->
                val (label, _, safeWhenZero) = featureLabels[key] ?: Triple(
                    key.replace("_", " ").replaceFirstChar { it.uppercase() },
                    Icons.Rounded.Language,
                    false
                )

                val isSafe = if (key in listOf("url_length", "domain_length", "subdomain_count")) {
                    value <= when (key) {
                        "url_length"     -> 75
                        "domain_length"  -> 20
                        "subdomain_count"-> 1
                        else             -> 0
                    }
                } else {
                    if (safeWhenZero) value == 1 else value == 0
                }

                val rowColor    = if (isSafe) CyberGreen else CyberRed
                val rowIcon     = if (isSafe) Icons.Rounded.CheckCircle else Icons.Rounded.GppBad
                val displayVal  = when (key) {
                    "is_https"             -> if (value == 1) "Yes" else "No"
                    "has_ip_in_domain"     -> if (value == 1) "Yes" else "No"
                    "has_at_symbol"        -> if (value == 1) "Yes" else "No"
                    "has_double_slash"     -> if (value == 1) "Yes" else "No"
                    "has_hyphen_in_domain" -> if (value == 1) "Yes" else "No"
                    "has_suspicious_path"  -> if (value == 1) "Found" else "None"
                    "is_url_shortener"     -> if (value == 1) "Yes" else "No"
                    else                   -> value.toString()
                }

                if (index > 0) {
                    HorizontalDivider(
                        color    = CyberSurface2,
                        modifier = Modifier.padding(vertical = 4.dp)
                    )
                }

                Row(
                    modifier          = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector        = rowIcon,
                        contentDescription = null,
                        tint               = rowColor,
                        modifier           = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text     = label,
                        fontSize = 13.sp,
                        color    = CyberTextSecondary,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        text       = displayVal,
                        fontSize   = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color      = rowColor
                    )
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Heuristic flags card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun HeuristicCard(
    score: Int,
    flags: List<String>,
    modifier: Modifier = Modifier
) {
    val scoreColor = when {
        score >= 60 -> CyberRed
        score >= 30 -> CyberAmber
        else        -> CyberGreen
    }

    Card(
        modifier = modifier.fillMaxWidth(),
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier          = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text       = "Heuristic Engine",
                        fontSize   = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color      = CyberTextPrimary
                    )
                    Text(
                        text     = "Local analysis — no network required",
                        fontSize = 11.sp,
                        color    = CyberTextMuted
                    )
                }

                // Score badge
                Box(
                    modifier         = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(scoreColor.copy(alpha = 0.15f))
                        .border(1.dp, scoreColor.copy(alpha = 0.4f), RoundedCornerShape(10.dp))
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text       = "Risk $score/100",
                        fontSize   = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color      = scoreColor
                    )
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            LinearProgressIndicator(
                progress   = { score / 100f },
                modifier   = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(RoundedCornerShape(8.dp)),
                color      = scoreColor,
                trackColor = CyberSurface2,
                strokeCap  = StrokeCap.Round
            )

            if (flags.isNotEmpty()) {
                Spacer(modifier = Modifier.height(14.dp))
                HorizontalDivider(color = CyberSurface2)
                Spacer(modifier = Modifier.height(10.dp))

                Text(
                    text     = "Detected Signals",
                    fontSize = 12.sp,
                    color    = CyberTextMuted
                )

                Spacer(modifier = Modifier.height(6.dp))

                flags.forEach { flag ->
                    val isPositive = flag.contains("No major")
                    Row(
                        modifier          = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 3.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector        = if (isPositive) Icons.Rounded.CheckCircle else Icons.Rounded.Warning,
                            contentDescription = null,
                            tint               = if (isPositive) CyberGreen else CyberAmber,
                            modifier           = Modifier.size(14.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text     = flag,
                            fontSize = 12.sp,
                            color    = if (isPositive) CyberTextMuted else CyberTextSecondary
                        )
                    }
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Action buttons row
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ActionRow(
    result: UrlScanResult,
    onWhitelist: () -> Unit,
    onReset: () -> Unit,
    modifier: Modifier = Modifier
) {
    var whitelisted by remember { mutableStateOf(result.isWhitelisted) }

    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {

        // Saved-to-history indicator
        if (result.savedToHistory) {
            Row(
                modifier          = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(CyberGreen.copy(alpha = 0.08f))
                    .border(0.5.dp, CyberGreen.copy(alpha = 0.3f), RoundedCornerShape(10.dp))
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector        = Icons.Rounded.History,
                    contentDescription = null,
                    tint               = CyberGreen,
                    modifier           = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text     = "Saved to Scan History",
                    fontSize = 12.sp,
                    color    = CyberGreen
                )
            }
        }

        Row(
            modifier            = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            // Whitelist button
            OutlinedButton(
                onClick  = {
                    if (!whitelisted) {
                        onWhitelist()
                        whitelisted = true
                    }
                },
                enabled  = !whitelisted,
                modifier = Modifier
                    .weight(1f)
                    .height(46.dp),
                shape  = RoundedCornerShape(12.dp),
                border = androidx.compose.foundation.BorderStroke(
                    1.dp,
                    if (whitelisted) CyberGreen.copy(alpha = 0.4f) else CyberCyan.copy(alpha = 0.5f)
                ),
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor         = if (whitelisted) CyberGreen else CyberCyan,
                    disabledContentColor = CyberGreen
                )
            ) {
                Icon(
                    imageVector        = if (whitelisted) Icons.Rounded.VerifiedUser else Icons.Rounded.LockOpen,
                    contentDescription = null,
                    modifier           = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text     = if (whitelisted) "Whitelisted" else "Whitelist URL",
                    fontSize = 13.sp
                )
            }

            // Scan another button
            Button(
                onClick  = onReset,
                modifier = Modifier
                    .weight(1f)
                    .height(46.dp),
                shape  = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = CyberCyan,
                    contentColor   = CyberBackground
                )
            ) {
                Icon(
                    imageVector        = Icons.Rounded.Search,
                    contentDescription = null,
                    modifier           = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(text = "Scan Another", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Idle placeholder
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun IdlePlaceholder(modifier: Modifier = Modifier) {
    Column(
        modifier            = modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Box(
            modifier = Modifier
                .size(80.dp)
                .clip(CircleShape)
                .background(
                    Brush.radialGradient(
                        listOf(CyberCyan.copy(alpha = 0.15f), Color.Transparent)
                    )
                ),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector        = Icons.Rounded.Language,
                contentDescription = null,
                tint               = CyberCyan.copy(alpha = 0.6f),
                modifier           = Modifier.size(38.dp)
            )
        }

        Text(
            text       = "Enter a URL above",
            fontSize   = 16.sp,
            fontWeight = FontWeight.Medium,
            color      = CyberTextSecondary
        )

        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf(
                "• ML backend classifier (10 phishing features)",
                "• Local heuristic engine (instant, offline-capable)",
                "• Typo-squatting + brand-abuse detection",
                "• Automatic history logging"
            ).forEach { line ->
                Text(text = line, fontSize = 12.sp, color = CyberTextMuted)
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared composables
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun SectionHeader(title: String, subtitle: String) {
    Column {
        Text(
            text       = title,
            fontSize   = 14.sp,
            fontWeight = FontWeight.SemiBold,
            color      = CyberTextPrimary
        )
        Text(
            text     = subtitle,
            fontSize = 11.sp,
            color    = CyberTextMuted
        )
    }
}
