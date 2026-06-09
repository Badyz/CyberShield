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
import androidx.compose.material.icons.rounded.Info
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
import androidx.compose.ui.graphics.Color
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
                        text     = "VirusTotal-powered phishing detection",
                        color    = CyberTextMuted,
                        fontSize = 11.sp
                    )
                }
            }
        }

        // URL input card
        item {
            UrlInputCard(
                urlInput    = urlInput,
                onUrlChange = { urlInput = it },
                onScan      = { viewModel.scanUrl(urlInput) },
                scanning    = uiState is UrlScanUiState.Scanning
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

            // VirusTotal engine breakdown (shown when VT data is available)
            if (result.vtTotal != null) {
                item {
                    VtEngineCard(result = result)
                }
            }

            // URL feature breakdown (always shown as supplementary info)
            if (result.features.isNotEmpty()) {
                item {
                    FeaturesCard(
                        features    = result.features,
                        isMlResult  = result.modelUsed.startsWith("ML:")
                    )
                }
            }

            // VT note / fallback reason (shown when ML was used as fallback)
            if (result.vtNote != null && result.vtTotal == null) {
                item {
                    VtNoteCard(note = result.vtNote)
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
                    Icon(
                        Icons.Rounded.Link, contentDescription = null,
                        tint = CyberTextMuted, modifier = Modifier.size(18.dp)
                    )
                },
                trailingIcon = {
                    if (urlInput.isNotBlank()) {
                        IconButton(onClick = { onUrlChange("") }) {
                            Icon(
                                Icons.Rounded.Clear, contentDescription = "Clear",
                                tint = CyberTextMuted, modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                },
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Uri,
                    imeAction    = ImeAction.Search
                ),
                keyboardActions = KeyboardActions(
                    onSearch = { if (urlInput.isNotBlank()) onScan() }
                )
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
                        modifier    = Modifier.size(16.dp),
                        color       = CyberBackground,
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
                color       = CyberCyan,
                strokeWidth = 3.dp,
                strokeCap   = StrokeCap.Round,
                modifier    = Modifier.size(40.dp)
            )
            Spacer(Modifier.height(10.dp))
            Text("Analysing URL…", color = CyberTextPrimary, fontWeight = FontWeight.SemiBold)
            Text("Querying VirusTotal (~90 engines)", color = CyberTextMuted, fontSize = 12.sp)
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Verdict explanation helpers
// ─────────────────────────────────────────────────────────────────────────────

/** One-sentence plain-English reason for the verdict. */
private fun buildVerdictReason(result: UrlScanUiState.Result): String {
    val total     = result.vtTotal     ?: 0
    val malicious = result.vtMalicious ?: 0
    val suspicious= result.vtSuspicious?: 0
    val harmless  = result.vtHarmless  ?: 0
    val score     = result.vtThreatScore ?: 0f

    return when {
        // ── VirusTotal results ───────────────────────────────────────────────
        result.modelUsed == "VirusTotal" && result.verdict == "PHISHING" ->
            "$malicious of $total engines confirmed this URL as malicious " +
            "(threat score ${"%.1f".format(score)}% ≥ 30% threshold)."

        result.modelUsed == "VirusTotal" && result.verdict == "SUSPICIOUS" ->
            "$suspicious of $total engines flagged suspicious signals " +
            "(threat score ${"%.1f".format(score)}%, between 5%–30% threshold)."

        result.modelUsed == "VirusTotal" && result.verdict == "SAFE" ->
            "$harmless of $total engines cleared this URL with 0 malicious detections."

        // ── Trusted whitelist ────────────────────────────────────────────────
        result.modelUsed == "TrustedDomainWhitelist" ->
            "This domain is on the globally trusted whitelist — no scan required."

        // ── ML fallback ──────────────────────────────────────────────────────
        result.modelUsed.startsWith("ML:") && result.verdict == "PHISHING" -> {
            val triggered = result.features.entries
                .filter { (k, v) -> k != "is_https" && v == 1 }
                .map { (k, _) -> k.replace("_", " ") }
            if (triggered.isEmpty()) "ML model classified URL pattern as phishing."
            else "ML model detected: ${triggered.take(3).joinToString(", ")}."
        }

        result.modelUsed.startsWith("ML:") && result.verdict == "SUSPICIOUS" ->
            "ML model found borderline phishing signals in the URL structure."

        result.modelUsed.startsWith("ML:") && result.verdict == "SAFE" -> {
            val httpsOk = result.features["is_https"] == 1
            if (httpsOk) "ML model found no phishing indicators — URL uses HTTPS with no suspicious patterns."
            else "ML model found no strong phishing indicators in the URL structure."
        }

        else -> "Verdict determined by ${result.modelUsed}."
    }
}

/** Short explanation of what the confidence percentage represents. */
private fun buildConfidenceExplanation(result: UrlScanUiState.Result): String {
    val total   = result.vtTotal     ?: 0
    val harmless= result.vtHarmless  ?: 0
    val score   = result.vtThreatScore ?: 0f
    val confPct = (result.confidence * 100).toInt()

    return when {
        result.modelUsed == "VirusTotal" && result.verdict == "SAFE" ->
            "Confidence = harmless ÷ total  →  $harmless ÷ $total = $confPct%"

        result.modelUsed == "VirusTotal" && result.verdict == "PHISHING" ->
            "Confidence = threat score ÷ 100  →  ${"%.1f".format(score)}% ÷ 100 = $confPct%"

        result.modelUsed == "VirusTotal" && result.verdict == "SUSPICIOUS" ->
            "Confidence = (score + 50) ÷ 100  →  (${"%.1f".format(score)} + 50) ÷ 100 = $confPct%"

        result.modelUsed == "TrustedDomainWhitelist" ->
            "Fixed at 99% — globally trusted domain, no scan needed."

        result.modelUsed.startsWith("ML:") ->
            "Confidence = Random Forest class probability estimate = $confPct%"

        else -> "$confPct% confidence"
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

    val modelLabel = when {
        result.modelUsed == "VirusTotal"             -> "VirusTotal"
        result.modelUsed == "TrustedDomainWhitelist" -> "Trusted Domain"
        result.modelUsed.startsWith("ML:")           -> "ML Model (VT fallback)"
        else                                          -> result.modelUsed
    }

    val verdictReason      = buildVerdictReason(result)
    val confidenceExplain  = buildConfidenceExplanation(result)

    Card(
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {

            // ── Verdict header row ────────────────────────────────────────────
            Row(
                verticalAlignment     = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier              = Modifier.fillMaxWidth()
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier         = Modifier
                            .size(40.dp)
                            .clip(CircleShape)
                            .background(bgColor)
                    ) {
                        Icon(
                            icon, contentDescription = null,
                            tint = accentColor, modifier = Modifier.size(22.dp)
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text(
                            text       = label,
                            color      = accentColor,
                            fontSize   = 18.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text     = "Source: $modelLabel",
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

            Spacer(Modifier.height(10.dp))

            // ── URL display ───────────────────────────────────────────────────
            Text(
                text     = result.url,
                color    = CyberTextSecondary,
                fontSize = 11.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )

            Spacer(Modifier.height(10.dp))

            // ── Why this verdict ──────────────────────────────────────────────
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(accentColor.copy(alpha = 0.07f))
                    .padding(horizontal = 10.dp, vertical = 8.dp)
            ) {
                Row(verticalAlignment = Alignment.Top) {
                    Icon(
                        Icons.Rounded.Info,
                        contentDescription = null,
                        tint     = accentColor,
                        modifier = Modifier.size(13.dp).padding(top = 1.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text     = verdictReason,
                        color    = accentColor,
                        fontSize = 11.sp,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            Spacer(Modifier.height(10.dp))

            // ── Confidence bar + formula ──────────────────────────────────────
            Row(
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment     = Alignment.CenterVertically,
                modifier              = Modifier.fillMaxWidth()
            ) {
                Text("Confidence", color = CyberTextMuted, fontSize = 11.sp)
                Text(
                    text     = "${(result.confidence * 100).toInt()}%",
                    color    = accentColor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
            Spacer(Modifier.height(4.dp))
            LinearProgressIndicator(
                progress   = { result.confidence },
                modifier   = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(RoundedCornerShape(3.dp)),
                color      = accentColor,
                trackColor = CyberSurface2,
                strokeCap  = StrokeCap.Round
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text     = confidenceExplain,
                color    = CyberTextMuted,
                fontSize = 10.sp
            )

            if (result.savedToHistory) {
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Rounded.Check, contentDescription = null,
                        tint = CyberGreen, modifier = Modifier.size(14.dp)
                    )
                    Spacer(Modifier.width(4.dp))
                    Text("Saved to scan history", color = CyberGreen, fontSize = 11.sp)
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// VirusTotal engine breakdown card
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun VtEngineCard(result: UrlScanUiState.Result) {
    val total      = result.vtTotal       ?: 0
    val malicious  = result.vtMalicious   ?: 0
    val suspicious = result.vtSuspicious  ?: 0
    val harmless   = result.vtHarmless    ?: 0
    val undetected = result.vtUndetected  ?: 0
    val score      = result.vtThreatScore ?: 0f

    // Decide which verdict threshold was triggered
    val verdictTrigger = when {
        malicious > 0  -> "Triggered: $malicious malicious engine(s) detected (any malicious = PHISHING)"
        score >= 30f   -> "Triggered: threat score ${"%.1f".format(score)}% ≥ 30% threshold → PHISHING"
        suspicious > 0 -> "Triggered: $suspicious suspicious engine(s) (any suspicious = SUSPICIOUS)"
        score >= 5f    -> "Triggered: threat score ${"%.1f".format(score)}% ≥ 5% threshold → SUSPICIOUS"
        else           -> "No malicious/suspicious engines → SAFE"
    }

    Card(
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            SectionLabel(text = "VirusTotal Engine Analysis")
            Spacer(Modifier.height(4.dp))
            Text(
                text     = "$total security engines consulted",
                color    = CyberTextMuted,
                fontSize = 11.sp
            )
            Spacer(Modifier.height(12.dp))

            // ── Engine count bars ─────────────────────���───────────────────────
            VtEngineRow(label = "Malicious",  count = malicious,  total = total, color = CyberRed)
            Spacer(Modifier.height(6.dp))
            VtEngineRow(label = "Suspicious", count = suspicious, total = total, color = CyberAmber)
            Spacer(Modifier.height(6.dp))
            VtEngineRow(label = "Harmless",   count = harmless,   total = total, color = CyberGreen)
            Spacer(Modifier.height(6.dp))
            VtEngineRow(label = "Undetected", count = undetected, total = total, color = CyberTextMuted)

            // ── Threat score formula ──────────────────────────────────────────
            Spacer(Modifier.height(12.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(CyberSurface2)
                    .padding(horizontal = 10.dp, vertical = 8.dp)
            ) {
                Column {
                    Text(
                        text       = "Threat Score Formula",
                        color      = CyberTextSecondary,
                        fontSize   = 10.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text     = "(malicious × 1.0 + suspicious × 0.5) ÷ total × 100",
                        color    = CyberTextMuted,
                        fontSize = 10.sp
                    )
                    if (total > 0) {
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text     = "= ($malicious × 1.0 + $suspicious × 0.5) ÷ $total × 100 = ${"%.2f".format(score)}%",
                            color    = when {
                                score >= 30f -> CyberRed
                                score >= 5f  -> CyberAmber
                                else         -> CyberGreen
                            },
                            fontSize   = 10.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text     = verdictTrigger,
                        color    = when {
                            malicious > 0 || score >= 30f -> CyberRed
                            suspicious > 0 || score >= 5f -> CyberAmber
                            else                          -> CyberGreen
                        },
                        fontSize   = 10.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }

            // ── VT note ("Cached result" / "Fresh analysis") ──────────────────
            if (!result.vtNote.isNullOrBlank()) {
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Rounded.Info,
                        contentDescription = null,
                        tint     = CyberCyan,
                        modifier = Modifier.size(12.dp)
                    )
                    Spacer(Modifier.width(4.dp))
                    Text(result.vtNote, color = CyberCyan, fontSize = 10.sp)
                }
            }
        }
    }
}

@Composable
private fun VtEngineRow(label: String, count: Int, total: Int, color: Color) {
    val fraction = if (total > 0) count.toFloat() / total.toFloat() else 0f
    Row(
        verticalAlignment     = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
        modifier              = Modifier.fillMaxWidth()
    ) {
        Text(
            text     = label,
            color    = CyberTextSecondary,
            fontSize = 12.sp,
            modifier = Modifier.width(90.dp)
        )
        LinearProgressIndicator(
            progress   = { fraction },
            modifier   = Modifier
                .weight(1f)
                .height(5.dp)
                .clip(RoundedCornerShape(3.dp)),
            color      = color,
            trackColor = CyberSurface2,
            strokeCap  = StrokeCap.Round
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text       = count.toString(),
            color      = if (count > 0) color else CyberTextMuted,
            fontSize   = 12.sp,
            fontWeight = if (count > 0) FontWeight.Bold else FontWeight.Normal,
            modifier   = Modifier.width(28.dp)
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// VT note card (shown when ML fallback was used)
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun VtNoteCard(note: String) {
    Card(
        colors   = CardDefaults.cardColors(containerColor = CyberAmber.copy(alpha = 0.08f)),
        shape    = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier          = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                Icons.Rounded.Info, contentDescription = null,
                tint     = CyberAmber,
                modifier = Modifier.size(16.dp)
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text     = note,
                color    = CyberAmber,
                fontSize = 11.sp,
                modifier = Modifier.weight(1f)
            )
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ML Features card
// ─────────────────────────────────────────────────────────────────────────────

/** Features where value=1 is a SAFE signal (green ✓). All other features are
 *  phishing indicators where value=1 is BAD (red ✗). */
private val SAFE_WHEN_PRESENT = setOf("is_https")

@Composable
private fun FeaturesCard(features: Map<String, Int>, isMlResult: Boolean = false) {
    // Count how many phishing signals are active
    val phishingSignals = features.entries.count { (k, v) -> k != "is_https" && v == 1 }
    val subtitle = when {
        isMlResult && phishingSignals == 0 -> "No phishing signals detected — all features look normal"
        isMlResult && phishingSignals == 1 -> "1 phishing signal detected — contributed to ML score"
        isMlResult && phishingSignals >  1 -> "$phishingSignals phishing signals detected — raised ML score"
        else                               -> "10 lexical features extracted from the URL string"
    }

    Card(
        colors   = CardDefaults.cardColors(containerColor = CyberSurface),
        shape    = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            SectionLabel(text = "URL Feature Analysis")
            Spacer(Modifier.height(2.dp))
            Text(text = subtitle, color = CyberTextMuted, fontSize = 10.sp)
            Spacer(Modifier.height(8.dp))
            features.entries.forEachIndexed { idx, (key, value) ->
                FeatureRow(
                    rawKey = key,
                    name   = featureLabel(key),
                    value  = value
                )
                if (idx < features.size - 1) Spacer(Modifier.height(4.dp))
            }
        }
    }
}

/** Human-friendly labels for each feature key. */
private fun featureLabel(key: String): String = when (key) {
    "is_https"             -> "Uses HTTPS (secure connection)"
    "has_ip_in_domain"     -> "IP address as domain (e.g. 192.168.1.1)"
    "has_at_symbol"        -> "@ symbol in URL (obfuscation trick)"
    "has_double_slash"     -> "Double slash in path (redirect trick)"
    "subdomain_count"      -> "Subdomain count"
    "has_hyphen_in_domain" -> "Hyphen in domain (e.g. paypa1-secure.com)"
    "domain_length"        -> "Domain length"
    "url_length"           -> "URL length (base path, no query string)"
    "has_suspicious_path"  -> "Suspicious keywords in path (login, verify…)"
    "is_url_shortener"     -> "URL shortener domain (bit.ly, tinyurl…)"
    else                   -> key.replace("_", " ").replaceFirstChar { it.uppercase() }
}

@Composable
private fun FeatureRow(rawKey: String, name: String, value: Int) {
    val present         = value == 1
    val isSafeIndicator = rawKey in SAFE_WHEN_PRESENT
    val isGood          = if (isSafeIndicator) present else !present

    Row(
        verticalAlignment     = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
        modifier              = Modifier.fillMaxWidth()
    ) {
        Text(
            text     = name,
            color    = CyberTextSecondary,
            fontSize = 12.sp,
            modifier = Modifier.weight(1f)
        )
        Box(
            contentAlignment = Alignment.Center,
            modifier         = Modifier
                .size(20.dp)
                .clip(CircleShape)
                .background(
                    if (isGood) CyberGreen.copy(alpha = 0.15f)
                    else        CyberRed.copy(alpha = 0.15f)
                )
        ) {
            Text(
                text       = if (isGood) "✓" else "✗",
                color      = if (isGood) CyberGreen else CyberRed,
                fontSize   = 10.sp,
                fontWeight = FontWeight.Bold
            )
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
                Icon(
                    Icons.Rounded.Shield, contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(4.dp))
                Text("Whitelist URL", fontSize = 12.sp)
            }
        } else if (result.isWhitelisted) {
            Box(
                modifier         = Modifier.weight(1f),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text       = "✓ Whitelisted",
                    color      = CyberGreen,
                    fontSize   = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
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
                Icon(
                    Icons.Rounded.Warning, contentDescription = null,
                    tint = CyberRed, modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text(message, color = CyberRed, fontSize = 12.sp)
            }
            IconButton(onClick = onDismiss, modifier = Modifier.size(24.dp)) {
                Icon(
                    Icons.Rounded.Clear, contentDescription = "Dismiss",
                    tint = CyberRed, modifier = Modifier.size(16.dp)
                )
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
        text          = text,
        color         = CyberCyan,
        fontSize      = 11.sp,
        fontWeight    = FontWeight.SemiBold,
        letterSpacing = 0.5.sp
    )
}

private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
