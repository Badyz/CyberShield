package com.badruddin.fypcybershield

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.navigation.compose.rememberNavController
import com.badruddin.fypcybershield.ui.navigation.NavGraph
import com.badruddin.fypcybershield.ui.theme.FYPCyberShieldTheme
import dagger.hilt.android.AndroidEntryPoint

/**
 * Single-Activity entry point.
 * @AndroidEntryPoint enables Hilt injection for the activity and all
 * Composables that call hiltViewModel() within it.
 *
 * The APK Download Observer background service is NOT auto-started here.
 * Users can enable it from the Settings screen. Auto-starting it in onCreate()
 * caused ANR crashes on Android 14+ due to foreground-service start restrictions.
 *
 * Runtime permissions requested here:
 *  - POST_NOTIFICATIONS (Android 13+)
 */
@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    // Register the notification permission launcher before onCreate()
    private val requestNotificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {
            // Result handled silently — notifications are non-critical
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        // Request POST_NOTIFICATIONS on Android 13+ (API 33+)
        // Without this, the phishing/threat notifications are silently dropped.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(
                    this,
                    Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                requestNotificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        setContent {
            FYPCyberShieldTheme {
                val navController = rememberNavController()
                NavGraph(navController = navController)
            }
        }
    }
}
