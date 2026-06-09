package com.badruddin.fypcybershield.service

import android.app.DownloadManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.database.Cursor
import android.net.Uri
import android.util.Log

/**
 * Interception Module — APK Download Monitor via DownloadManager broadcast.
 *
 * Architecture role:
 *   Receives [DownloadManager.ACTION_DOWNLOAD_COMPLETE] whenever the Android
 *   system DownloadManager finishes downloading any file. If the file is an
 *   APK, it triggers the existing scan pipeline in [ApkDownloadObserverService].
 *
 * Why DownloadManager instead of FileObserver?
 *   - FileObserver requires MANAGE_EXTERNAL_STORAGE (special permission, user
 *     must manually grant in Settings → Special App Access).
 *   - DownloadManager.ACTION_DOWNLOAD_COMPLETE is a system broadcast that fires
 *     for every completed download without needing elevated permissions.
 *   - Files downloaded via the system DownloadManager (Chrome, Firefox, stock
 *     browser) all trigger this broadcast reliably on all Android versions.
 *
 * The file content is accessed through a content URI via ContentResolver, so
 * no additional file-system storage permissions are required.
 */
class DownloadCompleteReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != DownloadManager.ACTION_DOWNLOAD_COMPLETE) return

        val downloadId = intent.getLongExtra(DownloadManager.EXTRA_DOWNLOAD_ID, -1L)
        if (downloadId == -1L) return

        Log.d(TAG, "DownloadManager completed download ID=$downloadId")

        val dm = context.getSystemService(Context.DOWNLOAD_SERVICE) as DownloadManager

        // Query the DownloadManager to get the details of the completed download
        val query = DownloadManager.Query().setFilterById(downloadId)
        val cursor: Cursor = dm.query(query) ?: return

        cursor.use { c ->
            if (!c.moveToFirst()) return

            // Check that the download succeeded
            val statusCol = c.getColumnIndex(DownloadManager.COLUMN_STATUS)
            val status = if (statusCol >= 0) c.getInt(statusCol) else return
            if (status != DownloadManager.STATUS_SUCCESSFUL) {
                Log.d(TAG, "Download $downloadId status=$status (not successful) — skipping")
                return
            }

            // Get the local file URI and display name
            val uriCol   = c.getColumnIndex(DownloadManager.COLUMN_LOCAL_URI)
            val titleCol = c.getColumnIndex(DownloadManager.COLUMN_TITLE)
            val mimeCol  = c.getColumnIndex(DownloadManager.COLUMN_MEDIA_TYPE)

            val localUri   = if (uriCol   >= 0) c.getString(uriCol)   else null
            val displayName = if (titleCol >= 0) c.getString(titleCol) else null
            val mimeType   = if (mimeCol  >= 0) c.getString(mimeCol)  else null

            Log.d(TAG, "Download complete: uri=$localUri name=$displayName mime=$mimeType")

            // Determine if this is an APK by MIME type or file name extension
            val isApk = mimeType?.equals("application/vnd.android.package-archive", ignoreCase = true) == true
                     || localUri?.endsWith(".apk", ignoreCase = true) == true
                     || displayName?.endsWith(".apk", ignoreCase = true) == true

            if (!isApk) {
                Log.d(TAG, "Download $downloadId is not an APK — skipping")
                return
            }

            val contentUri = localUri?.let {
                try { Uri.parse(it) } catch (_: Exception) { null }
            } ?: return

            Log.i(TAG, "APK download detected: $displayName  uri=$contentUri")

            // Ensure the service is running, then dispatch the scan
            ApkDownloadObserverService.start(context)
            ApkDownloadObserverService.scanFromUri(context, contentUri, displayName ?: "downloaded.apk")
        }
    }

    companion object {
        private const val TAG = "DownloadCompleteReceiver"
    }
}
