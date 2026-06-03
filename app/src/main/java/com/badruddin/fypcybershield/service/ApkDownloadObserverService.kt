@file:Suppress("NewApi")   // minSdk=26 satisfies all API requirements; IDE cache shows stale min=1

package com.badruddin.fypcybershield.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Environment
import android.os.FileObserver
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import com.badruddin.fypcybershield.MainActivity
import com.badruddin.fypcybershield.data.local.dao.ScanLogDao
import com.badruddin.fypcybershield.data.local.entity.ScanLogEntity
import com.badruddin.fypcybershield.data.remote.api.CyberShieldApiService
import com.badruddin.fypcybershield.data.remote.dto.HashScanRequest
import com.badruddin.fypcybershield.domain.model.ScanResult
import com.badruddin.fypcybershield.ui.screen.alert.ThreatBlockActivity
import com.badruddin.fypcybershield.utils.ApkScannerUtils
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.File
import javax.inject.Inject

/**
 * Interception Module — APK Download Observer Service.
 *
 * Architecture role:
 *   "The Interception Module (utilizing the FileObserver API) detects a CLOSE_WRITE
 *    event specifically on files terminating with the .apk extension."
 *
 * This foreground service:
 *  1. Registers a [FileObserver] on [Environment.DIRECTORY_DOWNLOADS].
 *  2. On [FileObserver.CLOSE_WRITE] of a *.apk file:
 *     a. Waits 500 ms for the write to fully flush.
 *     b. Extracts the package name and declared permissions from the APK manifest.
 *     c. Computes the SHA-256 hash of the file.
 *     d. POSTs {"hash":…,"permissions":[…]} to the backend /scan/hash endpoint.
 *     e. Persists the verdict to Room [ScanLogDao].
 *     f. If verdict is MALICIOUS → launches [ThreatBlockActivity] as a full-screen alert.
 *     g. If verdict is SUSPICIOUS → fires a system high-priority notification.
 *
 * The service runs as a Foreground Service to survive background process limits
 * on modern Android versions (API 26+).
 */
@AndroidEntryPoint
class ApkDownloadObserverService : Service() {

    @Inject lateinit var apiService: CyberShieldApiService
    @Inject lateinit var scanLogDao: ScanLogDao

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var fileObserver: FileObserver? = null

    // ── Service lifecycle ──────────────────────────────────────────────────────

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        // Call startForeground IMMEDIATELY — Android requires this within 5 s of
        // startForegroundService() or it will ANR-kill the process.
        startForeground(NOTIFICATION_ID, buildForegroundNotification())

        // Start the FileObserver on an IO thread so it never blocks the main thread.
        // The 300 ms delay also lets the emulator's external storage fully mount.
        serviceScope.launch {
            delay(300)
            startObservingDownloads()
            Log.i(TAG, "APK Download Observer started — watching Downloads folder")
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int =
        START_NOT_STICKY  // Do NOT auto-restart — user controls this from Settings

    override fun onDestroy() {
        fileObserver?.stopWatching()
        serviceScope.cancel()
        Log.i(TAG, "APK Download Observer stopped")
        super.onDestroy()
    }

    // ── FileObserver setup ─────────────────────────────────────────────────────

    // Called from serviceScope (IO thread) — safe to do file I/O here
    private fun startObservingDownloads() {
        val downloadsDir = Environment.getExternalStoragePublicDirectory(
            Environment.DIRECTORY_DOWNLOADS
        )
        // Create the directory if it doesn't exist (fresh emulator may not have it)
        if (!downloadsDir.exists()) {
            downloadsDir.mkdirs()
        }
        if (!downloadsDir.exists()) {
            Log.w(TAG, "Downloads directory unavailable: ${downloadsDir.absolutePath}")
            return
        }

        // FileObserver(File, Int) constructor requires API 29+
        // FileObserver(String, Int) constructor is available from API 1 but deprecated at 29
        fileObserver = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            object : FileObserver(downloadsDir, CLOSE_WRITE) {
                override fun onEvent(event: Int, path: String?) {
                    if (path != null && path.endsWith(".apk", ignoreCase = true)) {
                        val apkFile = File(downloadsDir, path)
                        Log.i(TAG, "CLOSE_WRITE: ${apkFile.absolutePath}")
                        onApkDownloaded(apkFile)
                    }
                }
            }
        } else {
            @Suppress("DEPRECATION")
            object : FileObserver(downloadsDir.absolutePath, CLOSE_WRITE) {
                override fun onEvent(event: Int, path: String?) {
                    if (path != null && path.endsWith(".apk", ignoreCase = true)) {
                        val apkFile = File(downloadsDir, path)
                        Log.i(TAG, "CLOSE_WRITE: ${apkFile.absolutePath}")
                        onApkDownloaded(apkFile)
                    }
                }
            }
        }.also { it.startWatching() }
    }

    // ── APK scan pipeline ──────────────────────────────────────────────────────

    /**
     * Called on every detected .apk CLOSE_WRITE event.
     * Runs entirely on [Dispatchers.IO] via [serviceScope].
     */
    private fun onApkDownloaded(apkFile: File) {
        serviceScope.launch {
            try {
                // 1. Brief pause to ensure the file descriptor is fully released
                delay(500)

                if (!apkFile.exists() || !apkFile.canRead()) {
                    Log.w(TAG, "APK not readable: ${apkFile.absolutePath}")
                    return@launch
                }

                Log.i(TAG, "Scanning downloaded APK: ${apkFile.name}")
                notifyScanning(apkFile.name)

                // 2. Extract metadata from the APK manifest
                val permissions = ApkScannerUtils.getApkPermissions(
                    this@ApkDownloadObserverService, apkFile.absolutePath
                )
                val packageInfo = packageManager.getPackageArchiveInfo(apkFile.absolutePath, 0)
                val packageName = packageInfo?.packageName ?: apkFile.nameWithoutExtension

                Log.d(TAG, "Package: $packageName  Permissions: ${permissions.size}")

                // 3. Compute SHA-256 hash (IO-bound, chunked)
                val sha256 = ApkScannerUtils.calculateSha256(apkFile.absolutePath)
                if (sha256 == null) {
                    Log.e(TAG, "Failed to compute SHA-256 for ${apkFile.name}")
                    return@launch
                }

                Log.d(TAG, "SHA-256: $sha256")

                // 4. POST to backend — hash + full permission list
                val response = apiService.scanHash(
                    HashScanRequest(
                        sha256Hash  = sha256,
                        packageName = packageName,
                        permissions = permissions
                    )
                )

                val verdict = response.verdict.uppercase()
                Log.i(TAG, "Verdict for ${apkFile.name}: $verdict (score=${response.threatScore}%)")

                // 5. Persist to Room
                val scanResult = when (verdict) {
                    "MALICIOUS"  -> ScanResult.MALICIOUS.name
                    "SUSPICIOUS" -> ScanResult.SUSPICIOUS.name
                    "CLEAN"      -> ScanResult.CLEAN.name
                    else         -> ScanResult.ERROR.name
                }
                scanLogDao.insertScanLog(
                    ScanLogEntity(
                        timestamp    = System.currentTimeMillis(),
                        packageName  = packageName,
                        threatResult = scanResult
                    )
                )

                // 6. Alert the user based on verdict
                when (verdict) {
                    "MALICIOUS" -> {
                        launchThreatBlockActivity(
                            apkFile    = apkFile,
                            packageName = packageName,
                            verdict    = verdict,
                            confidence = response.threatScore,
                            engines    = response.maliciousCount
                        )
                    }
                    "SUSPICIOUS" -> {
                        notifyThreat(
                            title   = "⚠ Suspicious APK Detected",
                            message = "${apkFile.name} flagged as suspicious (${response.threatScore.toInt()}% risk). " +
                                      "Review before installing.",
                            channelId = CHANNEL_THREATS
                        )
                    }
                    else -> {
                        notifyClean(apkFile.name)
                    }
                }

            } catch (e: Exception) {
                Log.e(TAG, "Scan failed for ${apkFile.name}: ${e.message}", e)
                notifyError(apkFile.name, e.localizedMessage ?: "Unknown error")
            }
        }
    }

    // ── Alert actions ──────────────────────────────────────────────────────────

    /**
     * Launch a full-screen blocking activity that prevents the user from
     * proceeding to install the malicious APK.
     */
    private fun launchThreatBlockActivity(
        apkFile: File,
        packageName: String,
        verdict: String,
        confidence: Float,
        engines: Int
    ) {
        val intent = Intent(this, ThreatBlockActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(ThreatBlockActivity.EXTRA_APK_PATH,    apkFile.absolutePath)
            putExtra(ThreatBlockActivity.EXTRA_PACKAGE_NAME, packageName)
            putExtra(ThreatBlockActivity.EXTRA_VERDICT,     verdict)
            putExtra(ThreatBlockActivity.EXTRA_CONFIDENCE,  confidence)
            putExtra(ThreatBlockActivity.EXTRA_ENGINES,     engines)
        }
        startActivity(intent)
    }

    // ── Notifications ──────────────────────────────────────────────────────────

    private fun notifyScanning(fileName: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(
            NOTIFICATION_SCAN_ID,
            NotificationCompat.Builder(this, CHANNEL_SCANNING)
                .setSmallIcon(android.R.drawable.ic_menu_search)
                .setContentTitle("CyberShield — Scanning")
                .setContentText("Analysing: $fileName")
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setOngoing(true)
                .build()
        )
    }

    private fun notifyThreat(title: String, message: String, channelId: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val mainIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        nm.notify(
            NOTIFICATION_THREAT_ID,
            NotificationCompat.Builder(this, channelId)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle(title)
                .setContentText(message)
                .setStyle(NotificationCompat.BigTextStyle().bigText(message))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setDefaults(Notification.DEFAULT_ALL)
                .setContentIntent(mainIntent)
                .setAutoCancel(true)
                .build()
        )
    }

    private fun notifyClean(fileName: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.cancel(NOTIFICATION_SCAN_ID)
        nm.notify(
            NOTIFICATION_CLEAN_ID,
            NotificationCompat.Builder(this, CHANNEL_SCANNING)
                .setSmallIcon(android.R.drawable.ic_menu_info_details)
                .setContentTitle("CyberShield — APK Safe")
                .setContentText("$fileName passed all security checks.")
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setAutoCancel(true)
                .build()
        )
    }

    private fun notifyError(fileName: String, error: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.cancel(NOTIFICATION_SCAN_ID)
        nm.notify(
            NOTIFICATION_CLEAN_ID,
            NotificationCompat.Builder(this, CHANNEL_SCANNING)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle("CyberShield — Scan Error")
                .setContentText("Could not scan $fileName: $error")
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setAutoCancel(true)
                .build()
        )
    }

    private fun buildForegroundNotification(): Notification {
        ensureChannels()
        val mainIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_FOREGROUND)
            .setSmallIcon(android.R.drawable.ic_menu_search)
            .setContentTitle("CyberShield Active")
            .setContentText("Monitoring Downloads for malicious APKs…")
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setContentIntent(mainIntent)
            .setOngoing(true)
            .build()
    }

    private fun ensureChannels() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        listOf(
            NotificationChannel(CHANNEL_FOREGROUND, "Background Monitor",  NotificationManager.IMPORTANCE_MIN),
            NotificationChannel(CHANNEL_SCANNING,   "Scan Status",         NotificationManager.IMPORTANCE_LOW),
            NotificationChannel(CHANNEL_THREATS,    "Threat Alerts",       NotificationManager.IMPORTANCE_HIGH),
        ).forEach { nm.createNotificationChannel(it) }
    }

    // ── Constants ──────────────────────────────────────────────────────────────

    companion object {
        private const val TAG = "ApkObserverService"

        const val CHANNEL_FOREGROUND = "cybershield_foreground"
        const val CHANNEL_SCANNING   = "cybershield_scanning"
        const val CHANNEL_THREATS    = "cybershield_threats"

        private const val NOTIFICATION_ID       = 1001
        private const val NOTIFICATION_SCAN_ID  = 1002
        private const val NOTIFICATION_THREAT_ID = 1003
        private const val NOTIFICATION_CLEAN_ID = 1004

        /** Call from MainActivity / BootReceiver to start the service. */
        fun start(context: Context) {
            context.startForegroundService(
                Intent(context, ApkDownloadObserverService::class.java)
            )
        }

        fun stop(context: Context) {
            context.stopService(
                Intent(context, ApkDownloadObserverService::class.java)
            )
        }
    }
}
