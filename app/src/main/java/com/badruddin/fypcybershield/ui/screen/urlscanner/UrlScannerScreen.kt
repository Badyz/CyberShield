package com.badruddin.fypcybershield.ui.screen.urlscanner

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.background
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
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Clear
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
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
import androidx.compose.ui.graphics.StrokeCap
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
import com.badruddin.fypcybershield.ui.viewmodel.UrlScanUiState
import com.badruddin.fypcybershield.ui.viewmodel.UrlScannerViewModel

// ─────────────────────────────────────────────────────────────────────────────
// URL Scanner Screen
// ─────────────────────────────────────────────────────────────────────────────

@Composable
fun UrlScannerScreen(
    viewModel: UrlScannerViewModel = hiltViewModel()
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    var urlInput by remember { mutableStateOf("") }

    LazyColumn(
        modifier            = Modifier
            .fillMaxSize()
            .background(CyberBackground),
        contentPadding      = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Header
        item {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier          = Modifier.padding(vertical = 4.dp)
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier         = Modifier
                        .size(38.dp)
                        .clip(CircleShape)
                        .background(CyberCyan.copy(alpha = 0.15f))
                ) {
                    Icon(
                        imageVector        = Icons.Rounded.Language,
                        contentDescription = null,
                        tint               = CyberCyan,
                        modifier           = Modifier.size(20.dp)
                    )
                }
                Spacer(Modifier.width(10.dp))
                Column {
                    Text(
                        text       = "URL Scanner",
                        color      = CyberTextPrimary,
                        fontSize   = 18.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text     = "ML-powered phishing detection",
                        color    = CyberTextMuted,
                        fontSize = 11.sp
                    )
                }
            }
        }

        // URL input card
        item {
            UrlInputCard(
                urlInput  = urlInput,
                onUrlChange = { urlInput = it },
                onScan    = { viewModel.scanUrl(urlInput) },
                scanning  = uiState is UrlScanUiState.Scanning
            )
        }

        // Scanning indicator
        item {
            AnimatedVisibility(
                visible = uiState is UrlScanUiState.Scanning,
                enter   = fadeIn() + slideInVertically(),
                exit    = fadeOut()
            ) {
                ScanningCard()
            }
        }

        // Error state
        item {
            if (uiState is UrlScanUiState.Error) {
                val err = uiState as UrlScanUiState.Error
                ErrorCard(message = err.message, onDismiss = { viewModel.reset() })
            }
        }

        // Result state
        if (uiState is UrlScanUiState.Result) {
            val result = uiState as UrlScanUiState.Result

            item {
                AnimatedVisibility(
                    visible = true,
                    enter   = fadeIn() + slideInVertically()
                ) {
                    VerdictCard(result = result)
                }
            }

            // ML features
            if (result.features.isNotEmpty()) {
                item {
                    FeaturesCard(features = result.features)
                }
            }

            // Heuristic flags
            if (result.redFlags.isNotEmpty()) {
                item {
                    HeuristicCard(
                        riskScore = result.heuristicScore,
                        redFlags  = result.redFlags
                    )
                }
            }

            // Action buttons
            item {
                ActionRow(
                    result      = result,
                    onWhitelist = { viewModel.whitelistCurrentUrl() },
                    onScanAgain = {
                        urlInput = ""
                        viewModel.reset()
                    }
                )
            }
        }

        item { Spacer(Modifier.height(24.dp)) }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// URL Input Card
// ─────────────────────────────────────────────────────────────────────────────

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun UrlInputCard(
    urlInput  : String,
    onUrlChange: (String) -> Unit,
    onScan    : () -> Unit,
    scanning  : Boolean
) {
    Card(
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text       = "Enter URL to scan",
                color      = CyberTextSecondary,
                fontSize   = 12.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value         = urlInput,
                onValueChange = onUrlChange,
                placeholder   = { Text("https://example.com", color = CyberTextMuted, fontSize = 13.sp) },
                singleLine    = true,
                modifier      = Modifier.fillMaxWidth(),
                shape         = RoundedCornerShape(12.dp),
                colors        = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor   = CyberCyan,
                    unfocusedBorderColor = CyberSurface2,
                    focusedTextColor     = CyberTextPrimary,
                    unfocusedTextColor   = CyberTextPrimary,
                    cursorColor          = CyberCyan
                ),
                leadingIcon  = {
                    Icon(Icons.Rounded.Link, contentDescription = null, tint = CyberTextMuted, modifier = Modifier.size(18.dp))
                },
                trailingIcon = {
                    if (urlInput.isNotBlank()) {
                        IconButton(onClick = { onUrlChange("") }) {
                            Icon(Icons.Rounded.Clear, contentDescription = "Clear", tint = CyberTextMuted, modifier = Modifier.size(18.dp))
                        }
                    }
                },
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Uri,
                    imeAction    = ImeAction.Search
                ),
                keyboardActions = KeyboardActions(onSearch = { if (urlInput.isNotBlank()) onScan() })
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick  = onScan,
                enabled  = urlInput.isNotBlank() && !scanning,
                modifier = Modifier.fillMaxWidth(),
                shape    = RoundedCornerShape(12.dp),
                colors   = ButtonDefaults.buttonColors(
                    containerColor         = CyberCyan,
                    disabledContainerColor = CyberSurface2
                )
            ) {
                if (scanning) {
                    CircularProgressIndicator(
                        modifier  = Modifier.size(16.dp),
                        color     = CyberBackground,
                        strokeWidth = 2.dp
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Scanning…", color = CyberBackground, fontWeight = FontWeight.SemiBold)
                } else {
                    Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Scan URL", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Scanning progress card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ScanningCard() {
    Card(
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier            = Modifier.padding(20.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            CircularProgressIndicator(
                color        = CyberCyan,
                strokeWidth  = 3.dp,
                strokeCap    = StrokeCap.Round,
                modifier     = Modifier.size(40.dp)
            )
            Spacer(Modifier.height(10.dp))
            Text("Analysing URL…", color = CyberTextPrimary, fontWeight = FontWeight.SemiBold)
            Text("Running ML model + heuristics", color = CyberTextMuted, fontSize = 12.sp)
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Verdict card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun VerdictCard(result: UrlScanUiState.Result) {
    val (accentColor, bgColor, icon, label) = when (result.verdict) {
        "PHISHING"   -> Quad(CyberRed,   CyberRed.copy(alpha = 0.1f),   Icons.Rounded.Warning, "PHISHING")
        "SUSPICIOUS" -> Quad(CyberAmber, CyberAmber.copy(alpha = 0.1f), Icons.Rounded.Warning, "SUSPICIOUS")
        else         -> Quad(CyberGreen, CyberGreen.copy(alpha = 0.1f), Icons.Rounded.Shield,  "SAFE")
    }

    Card(
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {

            // Verdict header
            Row(
                verticalAlignment    = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier             = Modifier.fillMaxWidth()
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier         = Modifier
                            .size(40.dp)
                            .clip(CircleShape)
                            .background(bgColor)
                    ) {
                        Icon(icon, contentDescription = null, tint = accentColor, modifier = Modifier.size(22.dp))
                    }
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text(label, color = accentColor, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                        Text(
                            text     = if (result.mlAvailable) "ML + Heuristic" else "Heuristic Only",
                            color    = CyberTextMuted,
                            fontSize = 11.sp
                        )
                    }
                }

                // Confidence badge
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(accentColor.copy(alpha = 0.15f))
                        .padding(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Text(
                        text       = "${(result.confidence * 100).toInt()}%",
                        color      = accentColor,
                        fontWeight = FontWeight.Bold,
                        fontSize   = 13.sp
                    )
                }
            }

            Spacer(Modifier.height(12.dp))

            // URL display
            Text(
                text     = result.url,
                color    = CyberTextSecondary,
                fontSize = 11.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )

            Spacer(Modifier.height(10.dp))

            // Confidence progress bar
            Text("Confidence", color = CyberTextMuted, fontSize = 11.sp)
            Spacer(Modifier.height(4.dp))
            LinearProgressIndicator(
                progress       = { result.confidence },
                modifier       = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
                color          = accentColor,
                trackColor     = CyberSurface2,
                strokeCap      = StrokeCap.Round
            )

            if (result.savedToHistory) {
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Check, contentDescription = null, tint = CyberGreen, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Saved to scan history", color = CyberGreen, fontSize = 11.sp)
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ML Features card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun FeaturesCard(features: Map<String, Int>) {
    Card(
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            SectionLabel(text = "ML Feature Analysis")
            Spacer(Modifier.height(8.dp))
            features.entries.forEachIndexed { idx, (key, value) ->
                FeatureRow(name = key.replace("_", " ").replaceFirstChar { it.uppercase() }, value = value)
                if (idx < features.size - 1) {
                    Spacer(Modifier.height(4.dp))
                }
            }
        }
    }
}

@Composable
private fun FeatureRow(name: String, value: Int) {
    val active = value == 1
    Row(
        verticalAlignment    = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
        modifier             = Modifier.fillMaxWidth()
    ) {
        Text(name, color = CyberTextSecondary, fontSize = 12.sp, modifier = Modifier.weight(1f))
        Box(
            contentAlignment = Alignment.Center,
            modifier         = Modifier
                .size(20.dp)
                .clip(CircleShape)
                .background(if (active) CyberRed.copy(alpha = 0.15f) else CyberGreen.copy(alpha = 0.15f))
        ) {
            Text(
                text     = if (active) "✓" else "✗",
                color    = if (active) CyberRed else CyberGreen,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Heuristic card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun HeuristicCard(riskScore: Int, redFlags: List<String>) {
    val scoreColor = when {
        riskScore >= 60 -> CyberRed
        riskScore >= 25 -> CyberAmber
        else            -> CyberGreen
    }

    Card(
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier              = Modifier.fillMaxWidth(),
                verticalAlignment     = Alignment.CenterVertically
            ) {
                SectionLabel(text = "Heuristic Analysis")
                Text(
                    text       = "Score: $riskScore/100",
                    color      = scoreColor,
                    fontSize   = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
            Spacer(Modifier.height(6.dp))
            LinearProgressIndicator(
                progress   = { riskScore / 100f },
                modifier   = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(3.dp)),
                color      = scoreColor,
                trackColor = CyberSurface2,
                strokeCap  = StrokeCap.Round
            )
            Spacer(Modifier.height(10.dp))
            redFlags.forEach { flag ->
                Row(verticalAlignment = Alignment.Top, modifier = Modifier.padding(vertical = 2.dp)) {
                    Text("•", color = CyberTextMuted, fontSize = 12.sp, modifier = Modifier.padding(end = 6.dp, top = 1.dp))
                    Text(flag, color = CyberTextSecondary, fontSize = 12.sp)
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Action row
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ActionRow(
    result     : UrlScanUiState.Result,
    onWhitelist: () -> Unit,
    onScanAgain: () -> Unit
) {
    Row(
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        modifier              = Modifier.fillMaxWidth()
    ) {
        if (!result.isWhitelisted && result.verdict != "PHISHING") {
            TextButton(
                onClick  = onWhitelist,
                modifier = Modifier.weight(1f),
                colors   = ButtonDefaults.textButtonColors(contentColor = CyberCyan)
            ) {
                Icon(Icons.Rounded.Shield, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("Whitelist URL", fontSize = 12.sp)
            }
        } else if (result.isWhitelisted) {
            Box(
                modifier          = Modifier.weight(1f),
                contentAlignment  = Alignment.Center
            ) {
                Text("✓ Whitelisted", color = CyberGreen, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            }
        }

        Button(
            onClick  = onScanAgain,
            modifier = Modifier.weight(1f),
            shape    = RoundedCornerShape(12.dp),
            colors   = ButtonDefaults.buttonColors(containerColor = CyberSurface2)
        ) {
            Text("Scan Another", fontSize = 12.sp, color = CyberTextPrimary)
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Error card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ErrorCard(message: String, onDismiss: () -> Unit) {
    Card(
        colors   = CardDefaults.cardColors(containerColor = CyberRed.copy(alpha = 0.1f)),
        shape    = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier              = Modifier.padding(12.dp),
            verticalAlignment     = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier          = Modifier.weight(1f)
            ) {
                Icon(Icons.Rounded.Warning, contentDescription = null, tint = CyberRed, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(8.dp))
                Text(message, color = CyberRed, fontSize = 12.sp)
            }
            IconButton(onClick = onDismiss, modifier = Modifier.size(24.dp)) {
                Icon(Icons.Rounded.Clear, contentDescription = "Dismiss", tint = CyberRed, modifier = Modifier.size(16.dp))
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun SectionLabel(text: String) {
    Text(
        text       = text,
        color      = CyberCyan,
        fontSize   = 11.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 0.5.sp
    )
}

/** Tiny helper so destructuring works in VerdictCard without a named data class. */
private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
