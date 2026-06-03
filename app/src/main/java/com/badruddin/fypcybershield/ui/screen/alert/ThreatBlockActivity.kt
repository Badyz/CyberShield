package com.badruddin.fypcybershield.ui.screen.alert

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.badruddin.fypcybershield.ui.theme.CyberAmber
import com.badruddin.fypcybershield.ui.theme.CyberBackground
import com.badruddin.fypcybershield.ui.theme.CyberBorder
import com.badruddin.fypcybershield.ui.theme.CyberRed
import com.badruddin.fypcybershield.ui.theme.CyberRedDim
import com.badruddin.fypcybershield.ui.theme.CyberSurface
import com.badruddin.fypcybershield.ui.theme.CyberTextPrimary
import com.badruddin.fypcybershield.ui.theme.CyberTextSecondary
import com.badruddin.fypcybershield.ui.theme.FYPCyberShieldTheme
import java.io.File

/**
 * Alerting Module — Full-Screen Threat Block Activity.
 *
 * Architecture role:
 *   "If the verdict is malicious, the Mobile Client triggers a full-screen 'Block'
 *    Activity, effectively preventing the user from proceeding to installation
 *    and safeguarding the device from infection."
 *
 * This Activity:
 *  - Occupies the FULL screen (no ActionBar, no navigation bar).
 *  - Shows the threat verdict, confidence score, engine count, and APK details.
 *  - Provides two actions:
 *      1. "Delete APK" — permanently removes the downloaded file.
 *      2. "I Understand the Risk" — dismisses the warning and lets the user proceed.
 *
 * Launched by the APK Download Observer Service via FLAG_ACTIVITY_NEW_TASK.
 */
class ThreatBlockActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val apkPath     = intent.getStringExtra(EXTRA_APK_PATH)    ?: ""
        val packageName = intent.getStringExtra(EXTRA_PACKAGE_NAME) ?: "Unknown"
        val verdict     = intent.getStringExtra(EXTRA_VERDICT)      ?: "MALICIOUS"
        val confidence  = intent.getFloatExtra(EXTRA_CONFIDENCE, 0f)
        val engines     = intent.getIntExtra(EXTRA_ENGINES, 0)
        val fileName    = File(apkPath).name

        setContent {
            FYPCyberShieldTheme {
                ThreatBlockScreen(
                    fileName    = fileName,
                    packageName = packageName,
                    verdict     = verdict,
                    confidence  = confidence,
                    engines     = engines,
                    onDeleteApk = {
                        deleteApk(apkPath)
                        finish()
                    },
                    onDismiss = {
                        Log.w("ThreatBlockActivity", "User chose to proceed despite MALICIOUS verdict: $packageName")
                        finish()
                    }
                )
            }
        }
    }

    private fun deleteApk(path: String) {
        try {
            val file = File(path)
            if (file.exists()) {
                val deleted = file.delete()
                Log.i("ThreatBlockActivity", "APK deleted: $deleted — $path")
            }
        } catch (e: Exception) {
            Log.e("ThreatBlockActivity", "Failed to delete APK: ${e.message}")
        }
    }

    companion object {
        const val EXTRA_APK_PATH     = "extra_apk_path"
        const val EXTRA_PACKAGE_NAME = "extra_package_name"
        const val EXTRA_VERDICT      = "extra_verdict"
        const val EXTRA_CONFIDENCE   = "extra_confidence"
        const val EXTRA_ENGINES      = "extra_engines"
    }
}

// ─────────────────────────────────���───────────────────────────────────────────
// Compose UI
// ─────────────────────────────────────────────────────────────────────────────

@Composable
private fun ThreatBlockScreen(
    fileName:    String,
    packageName: String,
    verdict:     String,
    confidence:  Float,
    engines:     Int,
    onDeleteApk: () -> Unit,
    onDismiss:   () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(CyberBackground)
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {

        Spacer(modifier = Modifier.height(48.dp))

        // ── Threat icon ────────────────────────────────────────────────────────
        Column(
            modifier = Modifier
                .size(120.dp)
                .clip(CircleShape)
                .background(CyberRedDim),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Icon(
                imageVector        = Icons.Rounded.Block,
                contentDescription = "Blocked",
                tint               = CyberRed,
                modifier           = Modifier.size(72.dp)
            )
        }

        Spacer(modifier = Modifier.height(24.dp))

        // ── Title ──────────────────────────────────────────────────────────────
        Text(
            text       = "⛔ INSTALLATION BLOCKED",
            color      = CyberRed,
            fontSize   = 22.sp,
            fontWeight = FontWeight.ExtraBold,
            letterSpacing = 1.sp,
            textAlign  = TextAlign.Center
        )

        Spacer(modifier = Modifier.height(8.dp))

        Text(
            text      = "This APK has been flagged as MALICIOUS by CyberShield's threat intelligence engine.",
            color     = CyberTextSecondary,
            fontSize  = 14.sp,
            textAlign = TextAlign.Center,
            lineHeight = 20.sp
        )

        Spacer(modifier = Modifier.height(24.dp))

        // ── Verdict card ───────────────────────────────────────────────────────
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors   = CardDefaults.cardColors(containerColor = CyberSurface),
            shape    = RoundedCornerShape(16.dp)
        ) {
            Column(modifier = Modifier.padding(20.dp)) {

                Text("THREAT REPORT", color = CyberRed, fontSize = 11.sp,
                    fontWeight = FontWeight.Bold, letterSpacing = 2.sp)

                Spacer(modifier = Modifier.height(16.dp))

                ThreatRow(label = "File",        value = fileName)
                ThreatRow(label = "Package",     value = packageName)
                ThreatRow(label = "Verdict",     value = verdict,
                    valueColor = if (verdict == "MALICIOUS") CyberRed else CyberAmber)
                ThreatRow(label = "Threat Score", value = "${confidence.toInt()}%",
                    valueColor = CyberRed)
                ThreatRow(label = "Engines Flagged", value = "$engines antivirus engines")

                Spacer(modifier = Modifier.height(12.dp))
                HorizontalDivider(color = CyberBorder.copy(alpha = 0.5f))
                Spacer(modifier = Modifier.height(12.dp))

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier          = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        imageVector        = Icons.Rounded.Warning,
                        contentDescription = null,
                        tint               = CyberAmber,
                        modifier           = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text     = "Powered by VirusTotal threat intelligence",
                        color    = CyberTextSecondary,
                        fontSize = 12.sp
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(32.dp))

        // ── Primary action — Delete ────────────────────────────────────────────
        Button(
            onClick  = onDeleteApk,
            modifier = Modifier.fillMaxWidth(),
            colors   = ButtonDefaults.buttonColors(containerColor = CyberRed),
            shape    = RoundedCornerShape(12.dp)
        ) {
            Icon(
                imageVector        = Icons.Rounded.Delete,
                contentDescription = null,
                modifier           = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text       = "Delete APK",
                fontSize   = 16.sp,
                fontWeight = FontWeight.Bold,
                modifier   = Modifier.padding(vertical = 6.dp)
            )
        }

        Spacer(modifier = Modifier.height(12.dp))

        // ── Secondary action — Dismiss ─────────────────────────────────────────
        OutlinedButton(
            onClick  = onDismiss,
            modifier = Modifier.fillMaxWidth(),
            colors   = ButtonDefaults.outlinedButtonColors(contentColor = CyberTextSecondary),
            shape    = RoundedCornerShape(12.dp)
        ) {
            Text(
                text     = "I Understand the Risk — Dismiss",
                fontSize = 13.sp,
                modifier = Modifier.padding(vertical = 4.dp)
            )
        }

        Spacer(modifier = Modifier.height(16.dp))

        Text(
            text      = "Installing malware can lead to data theft, device compromise,\nand financial fraud.",
            color     = CyberTextSecondary,
            fontSize  = 11.sp,
            textAlign = TextAlign.Center,
            lineHeight = 16.sp
        )

        Spacer(modifier = Modifier.height(32.dp))
    }
}

@Composable
private fun ThreatRow(
    label:      String,
    value:      String,
    valueColor: Color = CyberTextPrimary
) {
    Row(
        modifier          = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment     = Alignment.CenterVertically
    ) {
        Text(label, color = CyberTextSecondary, fontSize = 13.sp,
            modifier = Modifier.weight(0.4f))
        Text(value, color = valueColor, fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
            fontFamily = if (label == "File" || label == "Package") FontFamily.Monospace else FontFamily.Default,
            modifier   = Modifier.weight(0.6f),
            textAlign  = TextAlign.End)
    }
}
