@file:Suppress("NewApi")   // minSdk=26 satisfies all API requirements; IDE cache shows stale min=1

package com.badruddin.fypcybershield.service

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.widget.Toast
import androidx.core.app.NotificationCompat
import com.badruddin.fypcybershield.MainActivity
import com.badruddin.fypcybershield.data.remote.api.CyberShieldApiService
import com.badruddin.fypcybershield.data.remote.dto.UrlScanRequest
import com.badruddin.fypcybershield.di.AccessibilityServiceEntryPoint
import com.badruddin.fypcybershield.utils.UrlAnalysisUtils
import dagger.hilt.android.EntryPointAccessors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import android.content.Intent

/**
 * Interception Module — URL Accessibility Service.
 *
 * Architecture role:
 *   "The AccessibilityService — a privileged Android component — reads the screen
 *    content and identifies the URL string embedded in the message text."
 *
 * This service:
 *  1. Listens to [AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED] and
 *     [AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED] from supported MIM apps
 *     (WhatsApp, Telegram, Signal, SMS, Chrome).
 *  2. Extracts URL tokens from the event text using [UrlAnalysisUtils.extractUrl].
 *  3. Runs a fast local heuristic check first (no network, instant).
 *  4. If the URL looks suspicious, POSTs it to `/api/v1/scan/url` for full ML classification.
 *  5. If the ML model classifies "PHISHING":
 *     a. Fires a high-priority system notification with the warning.
 *     b. Shows a Toast: "Caution: Suspected Phishing Link".
 *
 * NOTE: Uses EntryPointAccessors (not @AndroidEntryPoint) because
 * AccessibilityService is created by the Android system before Hilt's
 * activity component graph is ready — direct @Inject would throw
 * UninitializedPropertyAccessException on some OEM ROMs.
 *
 * ### How to enable (user must do this once):
 *   Settings → Accessibility → Installed Services → CyberShield → Enable
 */
class CyberShieldAccessibilityService : AccessibilityService() {

    /**
     * Lazily obtained via EntryPointAccessors so we don't crash if the
     * Application hasn't fully initialised yet when the system binds us.
     */
    private val apiService: CyberShieldApiService? by lazy {
        runCatching {
            EntryPointAccessors
                .fromApplication(applicationContext, AccessibilityServiceEntryPoint::class.java)
                .cyberShieldApiService()
        }.getOrNull()
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Throttle: track the last URL we already scanned to avoid duplicate calls. */
    private var lastScannedUrl: String = ""
    private var lastScanTimeMs: Long = 0L

    // ── Lifecycle ──────────────────────────────────────────────────────────────

    override fun onServiceConnected() {
        super.onServiceConnected()
        // Configure programmatically (also declared in res/xml/accessibility_service_config.xml)
        serviceInfo = serviceInfo?.apply {
            eventTypes = AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED or
                         AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED
            feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC
            flags = AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS or
                    AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS
            packageNames = MONITORED_PACKAGES
            notificationTimeout = 300L  // ms between repeated events
        }
        ensureNotificationChannel()
        Log.i(TAG, "CyberShield AccessibilityService connected — monitoring: ${MONITORED_PACKAGES.joinToString()}")
    }

    override fun onInterrupt() {
        Log.w(TAG, "AccessibilityService interrupted")
    }

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
    }

    // ── Event handling ─────────────────────────────────────────────────────────

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        event ?: return

        // Collect all text from the event node tree
        val rawText = buildString {
            event.text.forEach { append(it).append(' ') }
            // Also crawl the source node for any text children
            event.source?.let { node ->
                for (i in 0 until node.childCount) {
                    node.getChild(i)?.text?.let { append(it).append(' ') }
                }
            }
        }.trim()

        if (rawText.isBlank()) return

        // Extract the first URL from the text block
        val url = UrlAnalysisUtils.extractUrl(rawText) ?: return

        // Throttle: skip if this exact URL was already processed within 10 seconds
        val now = System.currentTimeMillis()
        if (url == lastScannedUrl && (now - lastScanTimeMs) < 10_000L) return

        lastScannedUrl = url
        lastScanTimeMs = now

        Log.d(TAG, "URL detected in ${event.packageName}: $url")

        analyseUrl(url)
    }

    // ── URL analysis pipeline ──────────────────────────────────────────────────

    private fun analyseUrl(url: String) {
        serviceScope.launch {
            try {
                // Step 1: Fast local heuristic (no network — instant feedback)
                val localResult = UrlAnalysisUtils.analyzeUrlRisk(url)
                Log.d(TAG, "Local heuristic → score=${localResult.riskScore}  flags=${localResult.redFlags}")

                // If local score is clearly safe, skip the network call
                if (localResult.riskScore < 20) return@launch

                // Step 2: Full ML classification via backend (if available)
                val api = apiService
                if (api == null) {
                    // Hilt injection unavailable — fall back to heuristic-only
                    Log.w(TAG, "API service not available, using heuristic-only for: $url")
                    if (localResult.riskScore >= 60) {
                        notifyPhishingUrl(url, localResult.riskScore)
                        showToastOnMain("⚠ Caution: Suspected Phishing Link (offline check)")
                    }
                    return@launch
                }

                val response = api.scanUrl(UrlScanRequest(url = url))
                val prediction = response.prediction.uppercase()
                val confidence = (response.confidence * 100).toInt()

                Log.i(TAG, "ML verdict for $url: $prediction ($confidence% confidence)")

                when (prediction) {
                    "PHISHING" -> {
                        notifyPhishingUrl(url, confidence)
                        showToastOnMain("⚠ Caution: Suspected Phishing Link")
                    }
                    "SUSPICIOUS" -> {
                        if (localResult.riskScore >= 50) {
                            notifySuspiciousUrl(url, localResult.riskScore)
                        }
                    }
                }

            } catch (e: Exception) {
                // Network unavailable — fall back to local heuristic only
                Log.w(TAG, "Backend unreachable, using local heuristic only: ${e.message}")
                val localResult = UrlAnalysisUtils.analyzeUrlRisk(url)
                if (localResult.riskScore >= 70) {
                    notifyPhishingUrl(url, localResult.riskScore)
                    showToastOnMain("⚠ Caution: Suspected Phishing Link (offline check)")
                }
            }
        }
    }

    private fun showToastOnMain(message: String) {
        serviceScope.launch(Dispatchers.Main) {
            Toast.makeText(this@CyberShieldAccessibilityService, message, Toast.LENGTH_LONG).show()
        }
    }

    // ── Notifications ──────────────────────────────────────────────────────────

    private fun notificationManager() =
        getSystemService(NOTIFICATION_SERVICE) as NotificationManager

    private fun notifyPhishingUrl(url: String, confidence: Int) {
        val truncatedUrl = if (url.length > 60) url.take(57) + "…" else url
        val mainIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notification = NotificationCompat.Builder(this, CHANNEL_PHISHING)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("🛡 Phishing Link Detected!")
            .setContentText("Caution: Suspected Phishing Link")
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText(
                        "A URL in your messages has been identified as a phishing attempt.\n\n" +
                        "URL: $truncatedUrl\n" +
                        "Confidence: $confidence%\n\n" +
                        "Do NOT click this link."
                    )
            )
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setDefaults(Notification.DEFAULT_ALL)
            .setContentIntent(mainIntent)
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .build()

        notificationManager().notify(NOTIFICATION_PHISHING_ID, notification)
    }

    private fun notifySuspiciousUrl(url: String, riskScore: Int) {
        val truncatedUrl = if (url.length > 60) url.take(57) + "…" else url
        val notification = NotificationCompat.Builder(this, CHANNEL_PHISHING)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle("⚠ Suspicious Link Detected")
            .setContentText("Risk score: $riskScore/100 — proceed with caution")
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText("URL: $truncatedUrl\nRisk score: $riskScore/100\nVerify this link before clicking.")
            )
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()

        notificationManager().notify(NOTIFICATION_SUSPICIOUS_ID, notification)
    }

    private fun ensureNotificationChannel() {
        notificationManager().createNotificationChannel(
            NotificationChannel(
                CHANNEL_PHISHING,
                "Phishing Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Alerts when a phishing or suspicious URL is detected in messages"
                enableVibration(true)
                enableLights(true)
            }
        )
    }

    // ── Constants ──────────────────────────────────────────────────────────────

    companion object {
        private const val TAG = "CyberShieldA11y"

        const val CHANNEL_PHISHING       = "cybershield_phishing"
        private const val NOTIFICATION_PHISHING_ID   = 2001
        private const val NOTIFICATION_SUSPICIOUS_ID = 2002

        /**
         * Package names of apps whose screen content will be monitored.
         * The AccessibilityService only receives events from these packages.
         */
        val MONITORED_PACKAGES = arrayOf(
            "com.whatsapp",                      // WhatsApp
            "org.telegram.messenger",            // Telegram
            "org.thoughtcrime.securesms",        // Signal
            "com.google.android.apps.messaging", // Google Messages
            "com.samsung.android.messaging",     // Samsung Messages
            "com.android.mms",                   // AOSP Messages
            "com.android.chrome",                // Chrome browser
            "org.mozilla.firefox",               // Firefox
            "com.sec.android.app.sbrowser",      // Samsung Internet
            "co.uk.nothing.launcher",            // Nothing Launcher
        )
    }
}
