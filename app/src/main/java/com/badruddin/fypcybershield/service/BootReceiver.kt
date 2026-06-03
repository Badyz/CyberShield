package com.badruddin.fypcybershield.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * BootReceiver — logs device boot for diagnostics.
 *
 * The APK Download Observer Service is intentionally NOT auto-started on boot
 * because Android 14+ (API 34) restricts background foreground-service starts
 * from broadcast receivers for the "specialUse" service type.
 *
 * Users can enable the background APK monitor manually via the Settings screen.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED ||
            intent.action == "android.intent.action.QUICKBOOT_POWERON"
        ) {
            Log.i("BootReceiver", "Device booted — APK monitor can be enabled from Settings")
            // Service is started manually by the user from the Settings screen.
            // Auto-starting here causes process crashes on Android 14+ due to
            // background foreground-service start restrictions.
        }
    }
}
