@file:Suppress("NewApi")   // minSdk=26 satisfies all API requirements; IDE cache shows stale min=1

package com.badruddin.fypcybershield.service

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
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

/**
 * Interception Module — URL Accessibility Service.
 *
 * Architecture role:
 *   "The AccessibilityService reads screen content from MIM apps (WhatsApp,
 *    Telegram, Signal, SMS) and identifies embedded URL strings in real time."
 *
 * Pipeline (pure ML — no heuristic scoring):
 *  1. Listen to [AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED] and
 *     [AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED] from supported apps.
 *  2. Extract the first URL token from the event text.
 *  3. Throttle: skip the same URL if scanned within the last 10 seconds.
 *  4. POST the URL to `/api/v1/scan/url` for ML classification (RF/LR/SVM).
 *  5. Act on the ML verdict:
 *     - PHISHING  → high-priority notification + Toast
 *     - SUSPICIOUS → medium-priority notification
 *     - SAFE       → silent (no alert)
 *  6. If the backend is unreachable: show a one-time "Server offline" notification
 *     and do NOT fall back to a heuristic (pure ML design).
 *
 * NOTE: Uses EntryPointAccessors (not @AndroidEntryPoint) because
 * AccessibilityService is started by the Android OS before Hilt's component
 * graph is fully ready — direct @Inject would crash on some OEM ROMs.
 *
 * ### How to enable (user must do this once):
 *   Settings → Accessibility → Installed Services → CyberShield → Enable
 */
class CyberShieldAccessibilityService : AccessibilityService() {

    /**
     * Lazily obtained via EntryPointAccessors — safe even if Hilt isn't ready yet.
     * Returns null if the Application component is unavailable; the pipeline
     * handles the null case gracefully.
     */
    private val apiService: CyberShieldApiService? by lazy {
        runCatching {
            EntryPointAccessors
                .fromApplication(applicationContext, AccessibilityServiceEntryPoint::class.java)
                .cyberShieldApiService()
        }.getOrNull()
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Throttle: skip re-scanning the same URL within 10 seconds. */
    private var lastScannedUrl  = ""
    private var lastScanTimeMs  = 0L

    /** Suppress repeated "server offline" alerts to avoid notification spam. */
    private var serverOfflineNotifiedAt = 0L

    // ── Lifecycle ──────────────────────────────────────────────────────────────

    override fun onServiceConnected() {
        super.onServiceConnected()
        serviceInfo = serviceInfo?.apply {
            eventTypes   = AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED or
                           AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED
            feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC
            flags        = AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS or
                           AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS
            packageNames        = MONITORED_PACKAGES
            notificationTimeout = 300L
        }
        ensureNotificationChannel()
        Log.i(TAG, "Accessibility service connected — monitoring: ${MONITORED_PACKAGES.joinToString()}")
    }

    override fun onInterrupt() {
        Log.w(TAG, "Accessibility service interrupted")
    }

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
    }

    // ── Event handling ─────────────────────────────────────────────────────────

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        event ?: return

        // Collect text from the event node and its immediate children
        val rawText = buildString {
            event.text.forEach { append(it).append(' ') }
            event.source?.let { node ->
                for (i in 0 until node.childCount) {
                    node.getChild(i)?.text?.let { append(it).append(' ') }
                }
            }
        }.trim()

        if (rawText.isBlank()) return

        // Extract the first URL token — uses only the regex extractor, not scoring
        val url = UrlAnalysisUtils.extractUrl(rawText) ?: return

        // Throttle: don't re-scan the exact same URL within 10 s
        val now = System.currentTimeMillis()
        if (url == lastScannedUrl && (now - lastScanTimeMs) < 10_000L) return
        lastScannedUrl = url
        lastScanTimeMs = now

        Log.d(TAG, "URL detected in ${event.packageName}: $url")
        analyseUrlWithMl(url)
    }

    // ── Pure ML URL analysis pipeline ─────────────────────────────────────────

    private fun analyseUrlWithMl(url: String) {
        serviceScope.launch {
            val api = apiService
            if (api == null) {
                Log.w(TAG, "Hilt API service unavailable — cannot scan: $url")
                notifyServerOffline()
                return@launch
            }

            try {
                val response   = api.scanUrl(UrlScanRequest(url = url))
                val prediction = response.prediction.uppercase()
                val confidence = (response.confidence * 100).toInt()

                Log.i(TAG, "ML verdict: $prediction ($confidence%) for $url")

                when (prediction) {
                    "PHISHING" -> {
                        notifyPhishingUrl(url, confidence)
                        showToastOnMain("⚠ Phishing link detected! Do not click.")
                    }
                    "SUSPICIOUS" -> {
                        notifySuspiciousUrl(url, confidence)
                    }
                    // "SAFE" / anything else → silent, no alert
                }

            } catch (e: Exception) {
                Log.w(TAG, "Backend scan failed for $url: ${e.message}")
                notifyServerOffline()
            }
        }
    }

    // ── Helper ─────────────────────────────────────────────────────────────────

    private fun showToastOnMain(message: String) {
        serviceScope.launch(Dispatchers.Main) {
            Toast.makeText(this@CyberShieldAccessibilityService, message, Toast.LENGTH_LONG).show()
        }
    }

    // ── Notifications ──────────────────────────────────────────────────────────

    private fun notificationManager() =
        getSystemService(NOTIFICATION_SERVICE) as NotificationManager

    private fun notifyPhishingUrl(url: String, confidence: Int) {
        val truncated = if (url.length > 60) url.take(57) + "…" else url
        val tap = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notification = NotificationCompat.Builder(this, CHANNEL_PHISHING)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("🛡 Phishing Link Detected!")
            .setContentText("ML confidence: $confidence% — do NOT click this link.")
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText(
                        "A URL in your messages has been classified as PHISHING by the ML model.\n\n" +
                        "URL: $truncated\n" +
                        "ML Confidence: $confidence%\n\n" +
                        "Do NOT tap or share this link."
                    )
            )
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setDefaults(Notification.DEFAULT_ALL)
            .setContentIntent(tap)
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .build()

        notificationManager().notify(NOTIFICATION_PHISHING_ID, notification)
    }

    private fun notifySuspiciousUrl(url: String, confidence: Int) {
        val truncated = if (url.length > 60) url.take(57) + "…" else url
        val notification = NotificationCompat.Builder(this, CHANNEL_PHISHING)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle("⚠ Suspicious Link Detected")
            .setContentText("ML confidence: $confidence% — verify before clicking.")
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText(
                        "URL: $truncated\n" +
                        "ML Confidence: $confidence%\n\n" +
                        "This link may be suspicious. Verify it before tapping."
                    )
            )
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()

        notificationManager().notify(NOTIFICATION_SUSPICIOUS_ID, notification)
    }

    /**
     * Throttled "server offline" notification — fires at most once every 5 minutes
     * to avoid spamming the user when the backend is down.
     */
    private fun notifyServerOffline() {
        val now = System.currentTimeMillis()
        if (now - serverOfflineNotifiedAt < 5 * 60 * 1_000L) return
        serverOfflineNotifiedAt = now

        val notification = NotificationCompat.Builder(this, CHANNEL_PHISHING)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle("CyberShield — Backend Offline")
            .setContentText("URL scanning unavailable. Start the Python server to enable real-time ML protection.")
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setAutoCancel(true)
            .build()

        notificationManager().notify(NOTIFICATION_OFFLINE_ID, notification)
    }

    private fun ensureNotificationChannel() {
        notificationManager().createNotificationChannel(
            NotificationChannel(
                CHANNEL_PHISHING,
                "Phishing & URL Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Real-time alerts when a phishing or suspicious URL is detected in messages"
                enableVibration(true)
                enableLights(true)
            }
        )
    }

    // ── Constants ──────────────────────────────────────────────────────────────

    companion object {
        private const val TAG = "CyberShieldA11y"

        const val CHANNEL_PHISHING          = "cybershield_phishing"
        private const val NOTIFICATION_PHISHING_ID   = 2001
        private const val NOTIFICATION_SUSPICIOUS_ID = 2002
        private const val NOTIFICATION_OFFLINE_ID    = 2003

        /** Apps whose on-screen text content will be monitored. */
        val MONITORED_PACKAGES = arrayOf(
            "com.whatsapp",                       // WhatsApp
            "org.telegram.messenger",             // Telegram
            "org.thoughtcrime.securesms",         // Signal
            "com.google.android.apps.messaging",  // Google Messages
            "com.samsung.android.messaging",      // Samsung Messages
            "com.android.mms",                    // AOSP Messages
            "com.android.chrome",                 // Chrome
            "org.mozilla.firefox",                // Firefox
            "com.sec.android.app.sbrowser",       // Samsung Internet
            "co.uk.nothing.launcher",             // Nothing Launcher
        )
    }
}
